"""CLI: ``3lb check [configs...]`` — the CI gate entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from threelb import sidecar
from threelb.adapters import mcp
from threelb.check.level0 import check_session, server_notes
from threelb.check.level1 import check_level1, context_legs
from threelb.check.level2 import conformance_findings
from threelb.hosts import HOST_PROFILES, infer_host
from threelb.inference.infer import tag_server
from threelb.model import Finding, SessionModel, Severity


def analyze(
    config_path: Path, host_override: str | None = None
) -> tuple[SessionModel, sidecar.Sidecar, list[Finding]]:
    host = host_override or infer_host(str(config_path))
    sc = sidecar.load(config_path.parent)
    session = SessionModel(
        host=host,
        host_tags=HOST_PROFILES[host],
        servers=[tag_server(s, sc.overrides.get(s.name)) for s in mcp.parse_config(config_path)],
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
    check.add_argument("--json", action="store_true", dest="as_json", help="machine output")
    check.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity] + ["never"],
        default=Severity.HIGH.value,
        help="exit non-zero if any finding is at least this severe (default: high)",
    )
    args = parser.parse_args(argv)

    paths: list[Path] = args.paths or mcp.discover(Path.cwd())
    if not paths:
        print("3lb: no MCP config found (looked for: " + ", ".join(mcp.DISCOVERY_PATHS) + ")")
        return 2

    results: list[tuple[Path, SessionModel, sidecar.Sidecar, list[Finding]]] = []
    for path in paths:
        try:
            session, sc, findings = analyze(path, args.host)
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
            legs = ",".join(sorted(unions[name])) or "-"
            print(f"  context {name:<12} [{', '.join(ctx.servers)}]  legs:{legs}")
        for seam in sc.seams:
            print(f"  seam {seam.source} -> {seam.target}: {', '.join(seam.fields)}")
    else:
        print(
            f"  session legs: servers={{{', '.join(sorted(session.server_legs))}}} "
            f"with host={{{', '.join(sorted(session.all_legs))}}}"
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
