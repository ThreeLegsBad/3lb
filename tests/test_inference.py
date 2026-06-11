from threelb.inference.infer import tag_server
from threelb.model import Confidence, Leg, Server


def _server(identity: str, name: str = "s", env: dict[str, str] | None = None) -> Server:
    return Server(
        name=name,
        transport="stdio",
        identity=identity,
        config_path="test",
        command="npx",
        env=env or {},
    )


def test_known_server_gets_deterministic_tags():
    tagged = tag_server(_server("@modelcontextprotocol/server-github"))
    assert tagged.matched == "known-db"
    assert tagged.legs == {Leg.A, Leg.B, Leg.C}
    assert all(t.confidence == Confidence.DETERMINISTIC for t in tagged.tags)


def test_unknown_server_assumes_all_three_legs():
    tagged = tag_server(_server("acme.js"))
    assert tagged.matched == "unknown"
    assert tagged.legs == {Leg.A, Leg.B, Leg.C}
    assert all(t.confidence == Confidence.DEFAULT for t in tagged.tags)


def test_database_connection_string_is_deterministic_b():
    tagged = tag_server(_server("acme.js", env={"DB": "postgresql://h/prod"}))
    assert tagged.matched == "heuristic"
    b_tags = [t for t in tagged.tags if t.leg == Leg.B]
    assert any(t.confidence == Confidence.DETERMINISTIC for t in b_tags)


def test_credential_env_implies_b_and_c():
    tagged = tag_server(_server("acme.js", env={"ACME_API_KEY": "x"}))
    assert {Leg.B, Leg.C} <= tagged.legs
    assert Leg.A not in tagged.legs


def test_fetchy_name_implies_a_and_side_channel_c():
    tagged = tag_server(_server("some-web-scraper"))
    assert tagged.matched == "heuristic"
    assert Leg.A in tagged.legs
    c_tags = [t for t in tagged.tags if t.leg == Leg.C]
    assert c_tags and all(t.side_channel for t in c_tags)


def test_memory_name_marks_persistent():
    tagged = tag_server(_server("team-memory-store"))
    assert tagged.persistent
