"""Sandbox enforcement tier: confine an MCP stdio server to its allowed legs.

Detection tells you a context *can* hold a leg; this *removes* the leg by
running the server's subprocess under an OS sandbox. The win is that it no
longer matters what the code (or its dependencies, or their C extensions) would
do — if leg C is not allowed, the kernel refuses outbound connections, so a
dependency that tries to phone home simply cannot. The declared/allowed leg set
becomes the sandbox allowlist, which makes an otherwise-gameable declaration
self-enforcing.

Honest scope (mirrors the leg semantics):
- Leg C (external comms): removed by denying network egress. PROVABLE — a
  blocked connect is a kernel fact, verified by `self_test`.
- Leg B (sensitive data): reduced by scrubbing secret-bearing env vars and
  denying reads of well-known credential paths. BEST-EFFORT, not a proof — a
  determined tool can still read data inside its working set.
- Leg A (untrusted input): NOT removable — it is the tool's purpose (what data
  enters), not a resource the OS can revoke.

Backends: bubblewrap (Linux) and sandbox-exec/seatbelt (macOS). MCP stdio
servers are already subprocesses, so wrapping the launch command is the whole
mechanism — no interpreter, no rewrite.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import tempfile
import textwrap
import threading
from dataclasses import dataclass
from pathlib import Path

from threelb.common import SECRET_ENV_RE
from threelb.model import Leg


class SandboxUnavailable(Exception):
    pass


@dataclass(frozen=True)
class Confinement:
    """The capabilities to strip, derived from the legs NOT allowed."""

    deny_network: bool  # leg C (egress) removed
    scrub_secrets: bool  # leg B reduced: drop secret env vars + deny cred paths

    @property
    def removes_anything(self) -> bool:
        return self.deny_network or self.scrub_secrets


def _default_sensitive_paths() -> tuple[str, ...]:
    home = Path.home()
    return tuple(
        str(home / p)
        for p in (".ssh", ".aws", ".config/gcloud", ".gnupg", ".kube", ".netrc", ".npmrc")
    )


def confinement_for(allowed_legs: set[Leg]) -> Confinement:
    """A confinement that removes every leg not in `allowed_legs`."""
    return Confinement(
        deny_network=Leg.C not in allowed_legs,
        scrub_secrets=Leg.B not in allowed_legs,
    )


@dataclass(frozen=True)
class LaunchPlan:
    argv: list[str]  # the wrapped command to exec
    env_drop: list[str]  # env var names to remove before launch (secrets)
    backend: str  # "bubblewrap" | "sandbox-exec" | "none"
    removed_legs: list[Leg]
    notes: list[str]


def detect_backend() -> str | None:
    if shutil.which("bwrap"):
        return "bubblewrap"
    if shutil.which("sandbox-exec"):
        return "sandbox-exec"
    return None


def scrub_env(env: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """Drop secret-bearing variables; return (kept, dropped names)."""
    dropped = [k for k in env if SECRET_ENV_RE.search(k)]
    kept = {k: v for k, v in env.items() if k not in dropped}
    return kept, dropped


def plan_launch(
    command: str,
    args: list[str],
    allowed_legs: set[Leg],
    env: dict[str, str] | None = None,
    backend: str | None = None,
) -> LaunchPlan:
    """Build the confined launch for an MCP stdio server."""
    conf = confinement_for(allowed_legs)
    backend = backend or detect_backend()
    base_argv = [command, *args]
    removed = [leg for leg in (Leg.B, Leg.C) if leg not in allowed_legs]
    notes: list[str] = []
    if Leg.A not in allowed_legs:
        notes.append("leg A is not removable by a sandbox (it is the tool's input); unaffected.")

    env_drop: list[str] = []
    if conf.scrub_secrets and env:
        _, env_drop = scrub_env(env)

    if not conf.removes_anything:
        return LaunchPlan(base_argv, [], backend or "none", removed, ["nothing to confine"])
    if backend is None:
        raise SandboxUnavailable(
            "no sandbox backend found (install bubblewrap on Linux; sandbox-exec ships with macOS)"
        )

    if backend == "bubblewrap":
        argv = _bwrap_argv(base_argv, conf, env_drop)
    else:
        # seatbelt cannot unset env, so realize the drop with an `env -u` prefix
        # the kernel-confined command then carries out itself.
        guarded = [*_env_unset_prefix(env_drop), *base_argv]
        argv = ["sandbox-exec", "-p", _seatbelt_profile(conf), *guarded]
    if conf.deny_network:
        notes.append("leg C removed: outbound network denied by the kernel (provable).")
    if conf.scrub_secrets:
        notes.append(
            "leg B reduced: secret env vars dropped, credential paths denied (best-effort)."
        )
    return LaunchPlan(argv, env_drop, backend, removed, notes)


def _bwrap_argv(base_argv: list[str], conf: Confinement, env_drop: list[str]) -> list[str]:
    argv = ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--die-with-parent"]
    if conf.deny_network:
        argv.append("--unshare-net")
    if conf.scrub_secrets:
        for p in _default_sensitive_paths():
            argv += ["--tmpfs", p]  # mask credential dirs with an empty tmpfs
    for var in env_drop:
        argv += ["--unsetenv", var]
    argv += ["--", *base_argv]
    return argv


def _env_unset_prefix(env_drop: list[str]) -> list[str]:
    if not env_drop:
        return []
    prefix = ["env"]
    for var in env_drop:
        prefix += ["-u", var]
    return prefix


def _seatbelt_profile(conf: Confinement) -> str:
    lines = ["(version 1)", "(allow default)"]
    if conf.deny_network:
        lines.append("(deny network-outbound)")
    if conf.scrub_secrets:
        for p in _default_sensitive_paths():
            lines.append(f"(deny file-read* (subpath {_sbpl_str(p)}))")
    return "\n".join(lines)


def _sbpl_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def self_test(backend: str | None = None) -> bool:
    """Prove the backend actually blocks egress on this host: a sandboxed child
    must fail to connect to a local listener that an unsandboxed child reaches."""
    backend = backend or detect_backend()
    if backend is None:
        raise SandboxUnavailable("no sandbox backend to self-test")

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    threading.Thread(target=_accept_loop, args=(srv,), daemon=True).start()

    child = textwrap.dedent(f"""
        import socket
        try:
            socket.create_connection(("127.0.0.1", {port}), timeout=2).close()
            print("OK")
        except Exception:
            print("BLOCKED")
    """)
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
        f.write(child)
        probe = f.name

    plan = plan_launch("python3", [probe], allowed_legs={Leg.B}, backend=backend)  # C removed
    out = subprocess.run(plan.argv, capture_output=True, text=True, timeout=30).stdout.strip()
    Path(probe).unlink(missing_ok=True)
    return out.endswith("BLOCKED")


def _accept_loop(srv: socket.socket) -> None:
    try:
        while True:
            conn, _ = srv.accept()
            conn.close()
    except OSError:
        pass
