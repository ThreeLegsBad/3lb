from threelb.check.level0 import check_session
from threelb.hosts import HOST_PROFILES
from threelb.inference.infer import tag_server
from threelb.model import Confidence, Leg, Server, SessionModel, Severity
from threelb.sidecar import ServerOverride

SLACK = "@modelcontextprotocol/server-slack"


def _server(identity: str) -> Server:
    return Server(name="s", transport="stdio", identity=identity, config_path="test")


def test_readonly_slack_scopes_shed_leg_c():
    tagged = tag_server(
        _server(SLACK),
        ServerOverride(scopes=("channels:history", "channels:read", "users:read")),
    )
    assert tagged.matched == "scoped"
    assert tagged.legs == {Leg.A, Leg.B}
    assert all(t.confidence == Confidence.DETERMINISTIC for t in tagged.tags)


def test_write_scope_restores_leg_c():
    tagged = tag_server(_server(SLACK), ServerOverride(scopes=("channels:history", "chat:write")))
    assert tagged.legs == {Leg.A, Leg.B, Leg.C}


def test_unrecognized_scope_assumes_worst_case():
    tagged = tag_server(_server(SLACK), ServerOverride(scopes=("frobnicate:zorp",)))
    assert tagged.legs == {Leg.A, Leg.B, Leg.C}
    assert any("worst case" in t.rationale for t in tagged.tags)


NOTION = "mcp.notion.com"


def test_readonly_notion_sheds_leg_c():
    tagged = tag_server(_server(NOTION), ServerOverride(scopes=("read_content", "read_comments")))
    assert tagged.matched == "scoped"
    assert tagged.legs == {Leg.A, Leg.B}


def test_insert_only_notion_sheds_a_and_b():
    tagged = tag_server(_server(NOTION), ServerOverride(scopes=("insert_content",)))
    assert tagged.legs == {Leg.C}


def test_notion_read_user_is_b_only():
    tagged = tag_server(_server(NOTION), ServerOverride(scopes=("read_user_email",)))
    assert tagged.legs == {Leg.B}


def test_notion_unrecognized_capability_assumes_worst_case():
    tagged = tag_server(_server(NOTION), ServerOverride(scopes=("frobnicate",)))
    assert tagged.legs == {Leg.A, Leg.B, Leg.C}


def test_declared_legs_override_unknown_default():
    tagged = tag_server(
        _server("acme.js"), ServerOverride(legs={Leg.B: "reads internal inventory"})
    )
    assert tagged.matched == "declared"
    assert tagged.legs == {Leg.B}


def test_scoped_readonly_slack_session_passes_level0():
    servers = [
        tag_server(
            _server(SLACK),
            ServerOverride(scopes=("channels:history", "channels:read")),
        ),
        tag_server(_server("@modelcontextprotocol/server-postgres")),
    ]
    session = SessionModel(host="none", host_tags=HOST_PROFILES["none"], servers=servers)
    findings = {f.code: f for f in check_session(session)}
    assert "LT001" not in findings
    assert "LT004" not in findings
    assert findings["LT013"].severity == Severity.LOW  # scope claim is unverified
