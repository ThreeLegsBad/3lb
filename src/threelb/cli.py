"""CLI: ``3lb check [configs...]`` — the CI gate entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from threelb import sandbox, sidecar
from threelb.adapters import mcp
from threelb.check.level0 import check_session, server_notes
from threelb.check.level1 import check_level1, context_legs
from threelb.check.level2 import conformance_findings
from threelb.common import legs_str
from threelb.hosts import HOST_PROFILES, infer_host
from threelb.inference.infer import tag_server
from threelb.inference.known_tools import seed_registry
from threelb.inference.registry import (
    ChainedRegistry,
    Registry,
    RegistryError,
    load_registry_file,
)
from threelb.model import Finding, SessionModel, Severity


def analyze(
    config_path: Path,
    host_override: str | None = None,
    sidecar_path: Path | None = None,
    registry: Registry | None = None,
) -> tuple[SessionModel, sidecar.Sidecar, list[Finding]]:
    host = host_override or infer_host(str(config_path))
    sc = sidecar.load_file(sidecar_path) if sidecar_path else sidecar.load(config_path.parent)
    session = SessionModel(
        host=host,
        host_tags=HOST_PROFILES[host],
        servers=[
            tag_server(s, sc.overrides.get(s.name), registry) for s in mcp.parse_config(config_path)
        ],
    )
    if sc.contexts:
        # Level 1: the declared decomposition replaces the whole-session union.
        findings = check_level1(session, sc) + server_notes(session)
    else:
        findings = check_session(session)
    findings += conformance_findings(session, config_path.parent)
    findings.sort(key=lambda f: (-f.severity.rank, f.code))
    return session, sc, findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="3lb",
        description="Two legs good, three legs bad: enforce the Agents Rule of Two.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="check MCP configs against the Rule of Two (Level 0)")
    check.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="MCP config files (default: discover in current directory)",
    )
    check.add_argument(
        "--host",
        choices=sorted(HOST_PROFILES),
        default=None,
        help="host profile for built-in tool legs (default: inferred from config location)",
    )
    check.add_argument(
        "--sidecar",
        type=Path,
        default=None,
        help="path to the .3lb.json declarations (scopes/legs/contexts/seams); "
        "default: next to each config",
    )
    check.add_argument(
        "--registry",
        type=Path,
        default=None,
        help="JSON capability feed layered over the built-in seed registry "
        "(verified entries override the seed)",
    )
    check.add_argument("--json", action="store_true", dest="as_json", help="machine output")
    check.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity] + ["never"],
        default=Severity.HIGH.value,
        help="exit non-zero if any finding is at least this severe (default: high)",
    )

    sb = sub.add_parser(
        "sandbox", help="confine MCP stdio servers to their allowed legs (enforcement)"
    )
    sb.add_argument("paths", nargs="*", type=Path, help="MCP config files")
    sb.add_argument(
        "--host", choices=sorted(HOST_PROFILES), default=None, help="host profile for legs"
    )
    sb.add_argument("--sidecar", type=Path, default=None, help="path to the .3lb.json declarations")
    sb.add_argument(
        "--registry", type=Path, default=None, help="JSON capability feed over the seed"
    )
    sb.add_argument(
        "--self-test",
        action="store_true",
        help="prove the sandbox backend actually blocks egress on this host",
    )

    args = parser.parse_args(argv)
    if args.command == "sandbox":
        return _cmd_sandbox(args)
    return _cmd_check(args)


def _build_registry(registry_path: Path | None) -> Registry | None:
    """A verified feed layered over the seed (feed wins), or None for seed-only."""
    if registry_path is None:
        return None
    return ChainedRegistry((load_registry_file(registry_path), seed_registry()))


def _cmd_check(args: argparse.Namespace) -> int:
    paths: list[Path] = args.paths or mcp.discover(Path.cwd())
    if not paths:
        print("3lb: no MCP config found (looked for: " + ", ".join(mcp.DISCOVERY_PATHS) + ")")
        return 2

    try:
        registry = _build_registry(args.registry)
    except RegistryError as e:
        print(f"3lb: {e}", file=sys.stderr)
        return 2
    results: list[tuple[Path, SessionModel, sidecar.Sidecar, list[Finding]]] = []
    for path in paths:
        try:
            session, sc, findings = analyze(path, args.host, args.sidecar, registry)
        except (mcp.AdapterError, sidecar.SidecarError) as e:
            print(f"3lb: {e}", file=sys.stderr)
            return 2
        results.append((path, session, sc, findings))

    if args.as_json:
        print(json.dumps([_to_json(*r) for r in results], indent=2))
    else:
        for path, session, sc, findings in results:
            _render(path, session, sc, findings)

    if args.fail_on == "never":
        return 0
    threshold = Severity(args.fail_on).rank
    failed = any(f.severity.rank >= threshold for _, _, _, findings in results for f in findings)
    return 1 if failed else 0


def _cmd_sandbox(args: argparse.Namespace) -> int:
    backend = sandbox.detect_backend()
    if args.self_test:
        if backend is None:
            print("3lb: no sandbox backend available", file=sys.stderr)
            return 2
        ok = sandbox.self_test(backend)
        print(f"sandbox self-test ({backend}): egress {'BLOCKED ✓' if ok else 'NOT blocked ✗'}")
        return 0 if ok else 1

    print(f"sandbox backend: {backend or 'NONE (install bubblewrap on Linux)'}")
    paths: list[Path] = args.paths or mcp.discover(Path.cwd())
    if not paths:
        print("3lb: no MCP config found")
        return 2
    try:
        registry = _build_registry(args.registry)
    except RegistryError as e:
        print(f"3lb: {e}", file=sys.stderr)
        return 2
    for path in paths:
        try:
            session, sc, _ = analyze(path, args.host, args.sidecar, registry)
        except (mcp.AdapterError, sidecar.SidecarError) as e:
            print(f"3lb: {e}", file=sys.stderr)
            return 2
        print(f"\n{path}")
        for s in session.servers:
            if s.server.transport != "stdio":
                # A hosted/remote server runs on the provider's infrastructure;
                # there is no local process to confine. Say so rather than skip.
                legs = legs_str(s.legs)
                print(f"  {s.server.name:<16} remote ({s.server.transport}) — cannot be sandboxed")
                print(
                    "      - capability lives on the provider; confine it at YOUR egress "
                    f"boundary or don't grant all 3 legs (this one holds {{{legs}}})."
                )
                continue
            decl = sc.overrides.get(s.server.name)
            allowed = set(decl.legs) if decl and decl.legs else s.legs
            try:
                plan = sandbox.plan_launch(
                    s.server.command or "", s.server.args, allowed, s.server.env, backend
                )
            except sandbox.SandboxUnavailable as e:
                print(f"  {s.server.name}: {e}")
                continue
            removed = legs_str(plan.removed_legs, empty="none")
            allow_s = ",".join(sorted(allowed)) or "-"
            print(f"  {s.server.name:<16} allow={allow_s:<5} remove={removed}")
            for n in plan.notes:
                print(f"      - {n}")
            if plan.env_drop:
                print(f"      - dropping secret env: {', '.join(plan.env_drop)}")
            if plan.backend != "none" and plan.argv:
                preview = " ".join(plan.argv[:6]) + (" …" if len(plan.argv) > 6 else "")
                print(f"      $ {preview}")
    return 0


def _to_json(
    path: Path, session: SessionModel, sc: sidecar.Sidecar, findings: list[Finding]
) -> dict[str, object]:
    return {
        "config": str(path),
        "host": session.host,
        "contexts": {
            name: {
                "servers": list(ctx.servers),
                "host": ctx.host,
                "legs": sorted(context_legs(session, sc)[name]),
            }
            for name, ctx in sc.contexts.items()
        },
        "servers": [
            {
                "name": s.server.name,
                "identity": s.server.identity,
                "legs": sorted(s.legs),
                "matched": s.matched,
                "persistent": s.persistent,
            }
            for s in session.servers
        ],
        "session_legs": {
            "servers": sorted(session.server_legs),
            "with_host": sorted(session.all_legs),
        },
        "findings": [
            {
                "code": f.code,
                "severity": f.severity.value,
                "title": f.title,
                "detail": f.detail,
                "remediation": f.remediation,
            }
            for f in findings
        ],
    }


def _render(
    path: Path, session: SessionModel, sc: sidecar.Sidecar, findings: list[Finding]
) -> None:
    print(f"\n{path}  (host: {session.host})")
    for s in session.servers:
        legs = ",".join(sorted(s.legs)) or "-"
        print(f"  {s.server.name:<16} {s.server.identity:<44} legs:{legs:<6} [{s.matched}]")
    if sc.contexts:
        unions = context_legs(session, sc)
        for name, ctx in sc.contexts.items():
            legs = legs_str(unions[name])
            print(f"  context {name:<12} [{', '.join(ctx.servers)}]  legs:{legs}")
        for seam in sc.seams:
            print(f"  seam {seam.source} -> {seam.target}: {', '.join(seam.fields)}")
    else:
        print(
            f"  session legs: servers={{{legs_str(session.server_legs, sep=', ', empty='')}}} "
            f"with host={{{legs_str(session.all_legs, sep=', ', empty='')}}}"
        )
    if not findings:
        print("  ✓ no findings")
        return
    for f in findings:
        print(f"\n  [{f.severity.value.upper()}] {f.code}: {f.title}")
        for line in f.detail.splitlines():
            print(f"    {line}")
        print(f"    fix: {f.remediation}")


if __name__ == "__main__":
    sys.exit(main())
