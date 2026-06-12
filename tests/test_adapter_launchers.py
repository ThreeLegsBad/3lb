"""Launcher unwrapping: identity extraction through real-world wrappers.

Each case mirrors a pattern the corpus run surfaced as a wrapper-not-server
identity (bash/uv/docker/wsl/bridge). The job is to recover the actual
known-tools DB key from underneath the launcher.
"""

import pytest

from threelb.adapters.mcp import stdio_identity

_GH = "@modelcontextprotocol/server-github"


@pytest.mark.parametrize(
    ("command", "args", "expected"),
    [
        # direct runners (regression: must still work)
        ("npx", ["-y", f"{_GH}@1.2.3"], _GH),
        ("uvx", ["mcp-server-fetch"], "mcp-server-fetch"),
        ("python3", ["-m", "mcp_server_git"], "mcp_server_git"),
        # uv run (was reported as bare "uv")
        ("uv", ["run", "mcp-server-time"], "mcp-server-time"),
        ("uv", ["run", "--directory", "/srv/app", "mcp-server-git"], "mcp-server-git"),
        # uv global options BEFORE the subcommand
        ("uv", ["--directory", "/srv/app", "run", "main.py"], "main.py"),
        ("uv", ["--directory", "/app", "run", "k3s-mcp-server"], "k3s-mcp-server"),
        ("uv", ["run", "--with", "pandas", "python", "-m", "mcp_server_fetch"], "mcp_server_fetch"),
        ("uv", ["tool", "run", "mcp-server-sqlite"], "mcp-server-sqlite"),
        ("uv", ["run", "server.py"], "server.py"),
        # bash -c (was reported as bare "bash")
        ("bash", ["-c", "npx -y @scope/server"], "@scope/server"),
        ("bash", ["-lc", "cd /app && uv run mcp-server-x"], "mcp-server-x"),
        ("sh", ["-c", "source .venv/bin/activate && python -m my_server"], "my_server"),
        # docker run (was reported as bare "docker")
        ("docker", ["run", "-i", "--rm", "-e", "API_KEY=x", "mcp/everything"], "mcp/everything"),
        ("docker", ["run", "--rm", "ghcr.io/owner/img:latest"], "ghcr.io/owner/img"),
        # wsl.exe wrapper (Windows)
        ("wsl.exe", ["bash", "-c", "npx -y server-foo"], "server-foo"),
        ("wsl.exe", ["-d", "Ubuntu", "--", "uvx", "mcp-server-fetch"], "mcp-server-fetch"),
        # env prefix
        ("env", ["FOO=bar", "npx", "-y", "@scope/srv"], "@scope/srv"),
        # transport bridges -> the real target
        ("npx", ["-y", "mcp-remote", "https://mcp.example.com/sse"], "mcp.example.com"),
        ("npx", ["-y", "supergateway", "--stdio", "npx -y @real/server"], "@real/server"),
    ],
)
def test_identity_unwraps_launchers(command: str, args: list[str], expected: str):
    assert stdio_identity(command, args) == expected


def test_unresolvable_wrapper_falls_back_to_command():
    # A bash -c with no recognisable launch inside still yields *something*
    # stable, not a crash.
    assert stdio_identity("bash", ["-c", "exec 3<>/dev/tcp/host/port"]) != ""


def test_recursion_is_depth_bounded():
    # Pathological nesting must terminate.
    assert stdio_identity("bash", ["-c", "bash -c 'bash -c \"echo hi\"'"]) is not None
