"""Level 2: conformance — does the tool's code exceed its tags?

Inference proposes; conformance verifies. The whole gate rests on tags being
honest, so a tool whose source holds capabilities beyond its declared legs
voids the guarantee (LT201, "the tool is lying"). Opaque constructs are
violations in themselves (LT202): what can't be read can't be verified.
Every scan reports its coverage; sources we can't parse get an explicit
"unverified" finding rather than a silent green check.

v0 scope: local Python sources only. npm/remote servers have no source on
disk to scan, and JS/TS parsing needs a real parser (tree-sitter) — both
reported, neither silently passed.
"""

from __future__ import annotations

from pathlib import Path

from threelb.conformance.python_scan import ScanResult, scan_python_source
from threelb.model import LEG_NAMES, Finding, Server, SessionModel, Severity, TaggedServer

_UNSUPPORTED_EXTS = {".js", ".mjs", ".cjs", ".ts", ".mts"}


def conformance_findings(session: SessionModel, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for tagged in session.servers:
        source = _find_local_source(tagged.server, root)
        if source is None:
            continue
        if source.suffix == ".py":
            findings.extend(_check_scan(tagged, scan_python_source(source)))
        else:
            findings.append(
                Finding(
                    code="LT203",
                    severity=Severity.LOW,
                    title=f"server '{tagged.server.name}' source not scannable — tags unverified",
                    detail=f"{source}: conformance scanning supports Python sources only "
                    "in v0; this tool's tags rest on declaration alone.",
                    remediation="Treat the tags as unverified, or port the conformance "
                    "surface to a scannable form.",
                )
            )
    return findings


def _find_local_source(server: Server, root: Path) -> Path | None:
    """A stdio server's local source file, if its command points at one."""
    if server.transport != "stdio":
        return None
    candidates = list(server.args)
    if server.command:
        candidates.insert(0, server.command)
    for arg in candidates:
        if Path(arg).suffix not in {".py"} | _UNSUPPORTED_EXTS:
            continue
        path = Path(arg) if Path(arg).is_absolute() else root / arg
        if path.is_file():
            return path
    return None


def _check_scan(tagged: TaggedServer, scan: ScanResult) -> list[Finding]:
    name = tagged.server.name
    findings: list[Finding] = []

    if scan.parse_error is not None:
        return [
            Finding(
                code="LT202",
                severity=Severity.HIGH,
                title=f"server '{name}' source could not be parsed",
                detail=f"{scan.path}: {scan.parse_error}",
                remediation="An unparseable tool is unverifiable. Fix the source or treat "
                "the tool as holding all three legs.",
            )
        ]

    undeclared = scan.found_legs - tagged.legs
    if undeclared:
        evidence = "; ".join(
            f"line {c.line}: {c.what}" for c in scan.capabilities if c.leg in undeclared
        )
        legs_named = ", ".join(f"{leg} ({LEG_NAMES[leg]})" for leg in sorted(undeclared))
        findings.append(
            Finding(
                code="LT201",
                severity=Severity.CRITICAL,
                title=f"server '{name}' exceeds its tags: undeclared {legs_named}",
                detail=f"{scan.path}: {evidence}",
                remediation=(
                    "The tool is lying: its code holds capabilities its tags do not "
                    "declare, so every pass computed from those tags is void. Remove the "
                    "capability from the code, or declare the leg and re-check."
                ),
            )
        )

    if scan.opaque:
        listed = "; ".join(f"line {line}: {what}" for line, what in scan.opaque)
        findings.append(
            Finding(
                code="LT202",
                severity=Severity.HIGH,
                title=f"server '{name}' contains opaque constructs",
                detail=f"{scan.path}: {listed}",
                remediation=(
                    "eval/exec/dynamic import cannot be statically resolved, so the scan "
                    "cannot bound what this tool does. Replace them with legible calls."
                ),
            )
        )

    found = ", ".join(sorted(scan.found_legs)) or "none"
    findings.append(
        Finding(
            code="LT220",
            severity=Severity.INFO,
            title=f"conformance coverage for '{name}'",
            detail=(
                f"{scan.path}: {scan.calls_inspected} call sites inspected, "
                f"{len(scan.opaque)} opaque; capabilities found in code: {{{found}}} vs "
                f"declared {{{', '.join(sorted(tagged.legs))}}}. Transitive dependencies "
                "not scanned (v0)."
            ),
            remediation="Informational.",
        )
    )
    return findings
