"""Red-green tests for the code-review findings (S1-S3, D1)."""

from pathlib import Path

import pytest

from threelb import sandbox
from threelb.check.seam_safety import injection_safe
from threelb.common import SECRET_ENV_RE
from threelb.conformance.python_scan import scan_python_source
from threelb.model import Leg
from threelb.sidecar import SeamField


def _safe(pattern: str) -> bool:
    return injection_safe(SeamField(pattern=pattern))[0]


# --- S2: numeric escapes that encode letters must not be certified safe ------


@pytest.mark.parametrize(
    "pattern",
    [
        r"^[\x41]+$",  # \x41 == 'A'
        r"^\x41\x49$",  # 'AI'
        r"^[\x41-\x49]+$",  # hex range A-I (all-digit hex, slips the letter check)
        r"^\101$",  # octal 'A'
        r"^\N{LATIN SMALL LETTER A}$",
    ],
)
def test_numeric_escapes_encoding_letters_are_unsafe(pattern: str):
    assert not _safe(pattern), f"{pattern} encodes a letter and must be unsafe"


def test_plain_digit_escape_classes_stay_safe():
    assert _safe(r"^\d{4}-\d{2}$")  # regression: real letter-free patterns still pass


# --- S1: the emitted sandbox command must actually drop the secret env -------


def test_seatbelt_command_unsets_secret_env():
    plan = sandbox.plan_launch(
        "python3", ["s.py"], {Leg.C}, env={"API_KEY": "x", "PATH": "/bin"}, backend="sandbox-exec"
    )
    # B removed -> secrets scrubbed -> the command itself must unset them.
    assert "env" in plan.argv
    assert "-u" in plan.argv
    assert "API_KEY" in plan.argv
    assert "PATH" not in plan.argv  # non-secret kept


def test_bwrap_command_unsets_secret_env():
    plan = sandbox.plan_launch(
        "node", ["s.js"], {Leg.C}, env={"GITHUB_TOKEN": "x"}, backend="bubblewrap"
    )
    assert "--unsetenv" in plan.argv
    assert "GITHUB_TOKEN" in plan.argv


# --- S3: local-import following must not read files above the repo root ------


def test_import_above_repo_root_is_not_followed(tmp_path: Path):
    root = tmp_path / "repo"
    pkg = root / "pkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    # A capability-bearing file ABOVE the root the attacker's relative import targets.
    (tmp_path / "secret.py").write_text("import socket\n")
    (pkg / "entry.py").write_text("from ... import secret\n")  # walks up past root

    scan = scan_python_source(pkg / "entry.py", root=root)
    assert Leg.C not in scan.found_legs  # the outside file was not scanned/merged
    assert not scan.complete  # and it is honestly counted as unfollowed


# --- D1: one shared secret-env regex, matching the union of both old ones ----


@pytest.mark.parametrize(
    "name", ["GITHUB_TOKEN", "DB_PASSWORD", "X_API_KEY", "SSH_PRIVATE", "SIGNING_KEY", "MY_SECRET"]
)
def test_secret_env_regex_matches_credentials(name: str):
    assert SECRET_ENV_RE.search(name)


@pytest.mark.parametrize("name", ["PATH", "HOME", "LANG", "PWD"])
def test_secret_env_regex_ignores_plain_vars(name: str):
    assert not SECRET_ENV_RE.search(name)
