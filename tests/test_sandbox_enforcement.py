"""The proof: a confined subprocess actually cannot reach the network, while a
local operation still works. Skipped if no sandbox backend is on the host."""

import socket
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from threelb import sandbox
from threelb.model import Leg

_BACKEND = sandbox.detect_backend()
pytestmark = pytest.mark.skipif(_BACKEND is None, reason="no sandbox backend on this host")


def _serve() -> int:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def loop() -> None:
        try:
            while True:
                srv.accept()[0].close()
        except OSError:
            pass

    threading.Thread(target=loop, daemon=True).start()
    return port


def _run(plan_argv: list[str]) -> str:
    return subprocess.run(plan_argv, capture_output=True, text=True, timeout=30).stdout.strip()


def test_network_egress_is_blocked_but_local_read_works(tmp_path: Path):
    port = _serve()
    probe = tmp_path / "probe.py"
    probe.write_text(
        textwrap.dedent(f"""
        import socket
        try:
            socket.create_connection(("127.0.0.1", {port}), timeout=2).close()
            print("CONNECT_OK")
        except Exception:
            print("CONNECT_BLOCKED")
        print("READ_OK" if open(__file__).read() else "READ_FAIL")
    """)
    )
    # Unconfined (all legs) -> the phone-home succeeds.
    free = sandbox.plan_launch(sys.executable, [str(probe)], {Leg.A, Leg.B, Leg.C})
    assert "CONNECT_OK" in _run(free.argv)

    # Confined to B only -> leg C removed -> the same connection is blocked,
    # while the local file read still works.
    confined = sandbox.plan_launch(sys.executable, [str(probe)], {Leg.B})
    out = _run(confined.argv)
    assert "CONNECT_BLOCKED" in out
    assert "READ_OK" in out


def test_self_test_confirms_backend():
    assert sandbox.self_test(_BACKEND) is True
