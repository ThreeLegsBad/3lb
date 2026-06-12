"""Local-import following in the conformance scanner (the real-repo lever)."""

from pathlib import Path

from threelb.conformance.python_scan import scan_python_source
from threelb.model import Leg


def _w(p: Path, code: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(code)


def test_capability_two_hops_away_is_found(tmp_path: Path):
    # entry -> tools -> net, capability only in net.py
    _w(tmp_path / "entry.py", "from tools import run\n\ndef go():\n    run()\n")
    _w(tmp_path / "tools.py", "from net import fetch\n\ndef run():\n    fetch()\n")
    _w(tmp_path / "net.py", "import httpx\n\ndef fetch():\n    httpx.get('x')\n")
    scan = scan_python_source(tmp_path / "entry.py")
    assert {Leg.A, Leg.C} <= scan.found_legs
    assert scan.complete  # httpx is table-resolved; every local hop followed


def test_relative_package_imports_followed(tmp_path: Path):
    pkg = tmp_path / "srv"
    _w(pkg / "__init__.py", "")
    _w(pkg / "server.py", "from .handlers import handle\n\ndef main():\n    handle()\n")
    _w(pkg / "handlers.py", "import subprocess\n\ndef handle():\n    subprocess.run(['x'])\n")
    scan = scan_python_source(pkg / "server.py")
    assert Leg.C in scan.found_legs  # subprocess, found via the relative import
    assert "handlers.py" in " ".join(c.what for c in scan.capabilities)


def test_from_package_import_submodule(tmp_path: Path):
    # `from .tools import db` should resolve to tools/db.py
    pkg = tmp_path / "app"
    _w(pkg / "__init__.py", "")
    _w(pkg / "main.py", "from .tools import db\n\ndef go():\n    db.read()\n")
    _w(pkg / "tools" / "__init__.py", "")
    _w(pkg / "tools" / "db.py", "import sqlite3\n\ndef read():\n    pass\n")
    scan = scan_python_source(pkg / "main.py")
    assert Leg.B in scan.found_legs


def test_import_cycle_terminates(tmp_path: Path):
    _w(tmp_path / "a.py", "import b\nimport socket\n")
    _w(tmp_path / "b.py", "import a\n")
    scan = scan_python_source(tmp_path / "a.py")
    assert Leg.C in scan.found_legs  # socket; and it returns rather than looping


def test_entry_file_with_no_direct_capability_is_no_longer_blind(tmp_path: Path):
    # The "(none)" case from the real-repo run: a pure wiring file.
    _w(tmp_path / "entry.py", "from impl import register\n\nregister()\n")
    _w(tmp_path / "impl.py", "import requests\n\ndef register():\n    requests.get('x')\n")
    blind = scan_python_source(tmp_path / "entry.py")
    assert blind.found_legs  # not empty any more


def test_unresolved_local_import_still_counted(tmp_path: Path):
    # A relative import to a module that doesn't exist on disk stays unfollowed.
    _w(tmp_path / "entry.py", "from .missing import thing\n")
    scan = scan_python_source(tmp_path / "entry.py")
    assert not scan.complete
    assert scan.unfollowed_local
