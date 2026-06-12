import json
from pathlib import Path

import pytest

from threelb.inference.infer import tag_server
from threelb.inference.known_tools import seed_registry
from threelb.inference.registry import (
    ChainedRegistry,
    MappingRegistry,
    RegistryError,
    load_registry_file,
)
from threelb.model import Leg, Server


def _server(identity: str) -> Server:
    return Server(name="s", transport="stdio", identity=identity, config_path="t")


def test_seed_registry_knows_seed_entries():
    assert seed_registry().lookup("@modelcontextprotocol/server-github") is not None
    assert seed_registry().lookup("totally-unknown-pkg") is None


def test_feed_file_parses_into_a_registry(tmp_path: Path):
    feed = tmp_path / "feed.json"
    feed.write_text(
        json.dumps(
            {
                "servers": {
                    "acme-internal": {
                        "tags": [
                            {"leg": "B", "rationale": "reads inventory"},
                            {"leg": "C", "rationale": "posts orders", "side_channel": False},
                        ]
                    }
                }
            }
        )
    )
    reg = load_registry_file(feed)
    facts = reg.lookup("acme-internal")
    assert facts is not None
    assert {t.leg for t in facts.tags} == {Leg.B, Leg.C}


def test_unknown_server_becomes_known_via_feed(tmp_path: Path):
    feed = tmp_path / "feed.json"
    feed.write_text(
        json.dumps({"servers": {"acme.js": {"tags": [{"leg": "B", "rationale": "x"}]}}})
    )
    reg = ChainedRegistry((load_registry_file(feed), seed_registry()))

    # Without the feed, acme.js is unknown => all three legs.
    assert tag_server(_server("acme.js")).matched == "unknown"
    # With the feed, it is a known, scoped-down B-only server.
    tagged = tag_server(_server("acme.js"), registry=reg)
    assert tagged.matched == "known-db"
    assert tagged.legs == {Leg.B}


def test_feed_overrides_seed(tmp_path: Path):
    # A feed entry for an identity the seed also knows wins (it comes first).
    feed = tmp_path / "feed.json"
    feed.write_text(
        json.dumps(
            {
                "servers": {
                    "@modelcontextprotocol/server-github": {
                        "tags": [{"leg": "B", "rationale": "narrowed"}]
                    }
                }
            }
        )
    )
    reg = ChainedRegistry((load_registry_file(feed), seed_registry()))
    assert tag_server(_server("@modelcontextprotocol/server-github"), registry=reg).legs == {Leg.B}


def test_chained_registry_first_hit_wins():
    a = MappingRegistry({})
    b = seed_registry()
    chained = ChainedRegistry((a, b))
    assert chained.lookup("@modelcontextprotocol/server-github") is not None


def test_bad_feed_raises(tmp_path: Path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"servers": {"x": {"tags": [{"rationale": "no leg"}]}}}')
    with pytest.raises(RegistryError):
        load_registry_file(bad)
