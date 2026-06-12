import pytest

from threelb import sandbox
from threelb.model import Leg


def test_confinement_removes_unallowed_legs():
    conf = sandbox.confinement_for({Leg.A, Leg.B})  # C not allowed
    assert conf.deny_network is True
    assert conf.scrub_secrets is False  # B allowed


def test_confinement_b_only_removes_network_keeps_reads():
    conf = sandbox.confinement_for({Leg.B})  # A,C not allowed; B allowed
    assert conf.deny_network is True
    assert conf.scrub_secrets is False


def test_confinement_a_only_removes_b_and_c():
    conf = sandbox.confinement_for({Leg.A})
    assert conf.deny_network and conf.scrub_secrets


def test_scrub_env_drops_secrets_keeps_plain():
    kept, dropped = sandbox.scrub_env(
        {
            "PATH": "/bin",
            "GITHUB_TOKEN": "x",
            "DB_PASSWORD": "y",
            "HOME": "/h",
            "STRIPE_API_KEY": "z",
        }
    )
    assert set(dropped) == {"GITHUB_TOKEN", "DB_PASSWORD", "STRIPE_API_KEY"}
    assert kept == {"PATH": "/bin", "HOME": "/h"}


def test_plan_no_removal_when_all_allowed():
    plan = sandbox.plan_launch("python3", ["s.py"], {Leg.A, Leg.B, Leg.C}, backend="sandbox-exec")
    assert plan.argv == ["python3", "s.py"]  # unwrapped
    assert plan.removed_legs == []


def test_plan_wraps_for_seatbelt_when_network_removed():
    plan = sandbox.plan_launch("python3", ["s.py"], {Leg.B}, backend="sandbox-exec")
    assert plan.argv[0] == "sandbox-exec"
    assert "(deny network-outbound)" in plan.argv[2]
    assert Leg.C in plan.removed_legs


def test_plan_wraps_for_bubblewrap_when_network_removed():
    plan = sandbox.plan_launch("node", ["s.js"], {Leg.B}, backend="bubblewrap")
    assert plan.argv[0] == "bwrap"
    assert "--unshare-net" in plan.argv


def test_plan_scrubs_secret_env_when_b_removed():
    plan = sandbox.plan_launch(
        "python3", ["s.py"], {Leg.C}, env={"API_KEY": "x", "PATH": "/bin"}, backend="sandbox-exec"
    )
    assert plan.env_drop == ["API_KEY"]


def test_plan_raises_without_backend_when_confinement_needed(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(sandbox, "detect_backend", lambda: None)
    with pytest.raises(sandbox.SandboxUnavailable):
        sandbox.plan_launch("python3", ["s.py"], {Leg.B}, backend=None)


def test_plan_no_backend_needed_when_nothing_removed(monkeypatch: pytest.MonkeyPatch):
    # All legs allowed -> no confinement -> no backend required, no raise.
    monkeypatch.setattr(sandbox, "detect_backend", lambda: None)
    plan = sandbox.plan_launch("python3", ["s.py"], {Leg.A, Leg.B, Leg.C}, backend=None)
    assert plan.argv == ["python3", "s.py"]
