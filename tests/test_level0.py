from threelb.check.level0 import check_session
from threelb.hosts import HOST_PROFILES
from threelb.inference.infer import tag_server
from threelb.model import Server, SessionModel, Severity


def _session(*identities: str, host: str = "none") -> SessionModel:
    servers = [
        tag_server(Server(name=f"s{i}", transport="stdio", identity=ident, config_path="test"))
        for i, ident in enumerate(identities)
    ]
    return SessionModel(host=host, host_tags=HOST_PROFILES[host], servers=servers)


def _codes(session: SessionModel) -> dict[str, Severity]:
    return {f.code: f.severity for f in check_session(session)}


def test_canonical_support_agent_is_critical():
    codes = _codes(
        _session(
            "@modelcontextprotocol/server-slack",  # A: public-facing chat
            "@modelcontextprotocol/server-postgres",  # B: CRM
            "@stripe/mcp",  # C: refunds
        )
    )
    assert codes["LT001"] == Severity.CRITICAL


def test_side_channel_only_c_downgrades_to_high():
    codes = _codes(
        _session(
            "mcp-server-fetch",  # A + side-channel C only
            "@modelcontextprotocol/server-postgres",  # B
        )
    )
    assert codes["LT001"] == Severity.HIGH


def test_readonly_session_passes():
    codes = _codes(
        _session(
            "@modelcontextprotocol/server-postgres",
            "@modelcontextprotocol/server-sequential-thinking",
        )
    )
    assert "LT001" not in codes
    assert "LT002" not in codes
    assert "LT003" not in codes


def test_unknown_driven_trifecta_is_high_with_tagging_remediation():
    findings = check_session(_session("acme.js", "@modelcontextprotocol/server-postgres"))
    by_code = {f.code: f for f in findings}
    assert "LT001" not in by_code
    assert by_code["LT003"].severity == Severity.HIGH
    assert "tag or remove" in by_code["LT003"].remediation.lower()
    assert by_code["LT010"].severity == Severity.MEDIUM


def test_host_builtins_completing_trifecta_is_medium():
    codes = _codes(_session("@modelcontextprotocol/server-postgres", host="claude-code"))
    assert codes["LT002"] == Severity.MEDIUM
    assert "LT001" not in codes


def test_single_server_trifecta_flagged_as_unsplittable():
    codes = _codes(_session("@modelcontextprotocol/server-github"))
    assert codes["LT001"] == Severity.CRITICAL
    assert codes["LT004"] == Severity.HIGH


def test_two_legs_reports_capability_budget():
    findings = check_session(_session("mcp-server-fetch"))  # A + side-channel C
    by_code = {f.code: f for f in findings}
    assert by_code["LT020"].severity == Severity.INFO
    assert "B" in by_code["LT020"].title


def test_persistent_memory_flagged_for_laundering():
    codes = _codes(_session("@modelcontextprotocol/server-memory"))
    assert codes["LT012"] == Severity.MEDIUM
