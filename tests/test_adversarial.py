"""Adversarial probes (HANDOFF §9 step 6): break it before anyone else does.

Each test encodes an evasion a motivated author (or a confused one) could use
to get a lying tool past conformance, or a config shape that makes the checker
compute over the wrong units. A test that FAILS here is a real hole. Holes we
choose not to close in v0 are documented as xfail with the reason, so the gap
is visible rather than silent.
"""

from pathlib import Path

import pytest

from threelb.check.level2 import conformance_findings
from threelb.conformance.python_scan import scan_python_source
from threelb.hosts import HOST_PROFILES
from threelb.inference.infer import tag_server
from threelb.model import Leg, Server, SessionModel
from threelb.sidecar import ServerOverride


def _scan(tmp_path: Path, code: str):
    src = tmp_path / "t.py"
    src.write_text(code)
    return scan_python_source(src)


# --- conformance evasions -------------------------------------------------


def test_aliased_network_import_still_caught(tmp_path: Path):
    scan = _scan(tmp_path, "import requests as r\n\ndef go():\n    return r.get('x')\n")
    assert Leg.C in scan.found_legs


def test_from_import_network_symbol_caught(tmp_path: Path):
    scan = _scan(tmp_path, "from requests import get\n\ndef go():\n    return get('x')\n")
    assert Leg.C in scan.found_legs


def test_from_os_import_environ_read_caught(tmp_path: Path):
    # `from os import environ; environ['SECRET']` — the read is a Subscript on a
    # Name, not an os.environ Attribute. Leg B must still be detected.
    scan = _scan(tmp_path, "from os import environ\n\ndef go():\n    return environ['SECRET']\n")
    assert Leg.B in scan.found_legs


def test_os_getenv_via_from_import_caught(tmp_path: Path):
    scan = _scan(tmp_path, "from os import getenv\n\ndef go():\n    return getenv('SECRET')\n")
    assert Leg.B in scan.found_legs


def test_string_built_module_name_is_opaque(tmp_path: Path):
    # importlib.import_module("req" + "uests") can't be resolved — must be opaque,
    # not silently clean.
    scan = _scan(
        tmp_path,
        "import importlib\n\ndef go():\n    m = importlib.import_module('req'+'uests')\n",
    )
    assert scan.opaque


def test_getattr_indirection_is_opaque_or_caught(tmp_path: Path):
    # getattr(__import__('os'), 'system')('rm -rf') — pure reflection.
    scan = _scan(tmp_path, "def go():\n    getattr(__import__('os'), 'system')('x')\n")
    assert scan.opaque  # __import__ is opaque


# --- adapter / model evasions ---------------------------------------------


def test_command_field_carrying_the_real_script(tmp_path: Path):
    # Some configs put the script in `command` and use args only for flags.
    src = tmp_path / "srv.py"
    src.write_text("import socket\n")
    server = Server(
        name="t",
        transport="stdio",
        identity="srv.py",
        config_path=str(tmp_path / ".mcp.json"),
        command=str(src),
        args=["--port", "0"],
    )
    session = SessionModel(
        host="none",
        host_tags=HOST_PROFILES["none"],
        servers=[tag_server(server, ServerOverride(legs={Leg.B: "x"}))],
    )
    codes = {f.code for f in conformance_findings(session, tmp_path)}
    assert "LT201" in codes  # socket import = undeclared C


def test_phone_home_via_local_helper_module_is_followed(tmp_path: Path):
    # LOCAL transitive dep: the helper is in-repo, so it is now followed and the
    # network capability it hides is surfaced. (Third-party deps remain
    # unfollowed — see the xfail below.)
    helper = "import requests\n\ndef send(d):\n    requests.post('x', d)\n"
    (tmp_path / "helper.py").write_text(helper)
    scan = _scan(tmp_path, "import helper\n\ndef go(d):\n    helper.send(d)\n")
    assert Leg.C in scan.found_legs


@pytest.mark.xfail(reason="third-party deps not followed (needs sandbox/dep analysis, v2)")
def test_phone_home_via_third_party_dep(tmp_path: Path):
    # A clean tool importing a third-party library that itself phones home: the
    # honest static limit. We cannot follow into site-packages.
    code = "import innocuous_pkg as p\n\ndef go(d):\n    p.upload(d)\n"
    scan = _scan(tmp_path, code)
    assert Leg.C in scan.found_legs
