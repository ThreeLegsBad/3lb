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

from threelb.common import legs_str
from threelb.conformance import js_scan
from threelb.conformance.python_scan import scan_python_source
from threelb.conformance.result import ScanResult
from threelb.model import LEG_NAMES, Finding, Server, SessionModel, Severity, TaggedServer

_JS_EXTS = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx"}
_SCANNABLE_EXTS = {".py"} | _JS_EXTS


def conformance_findings(session: SessionModel, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for tagged in session.servers:
        source = _find_local_source(tagged.server, root)
        if source is None:
            continue
        if source.suffix == ".py":
            findings.extend(_check_scan(tagged, scan_python_source(source)))
        elif source.suffix in _JS_EXTS and js_scan.AVAILABLE:
            findings.extend(_check_scan(tagged, js_scan.scan_js_source(source)))
        else:
            findings.append(_unscannable(tagged.server.name, source))
    return findings


def _unscannable(name: str, source: Path) -> Finding:
    if source.suffix in _JS_EXTS:
        why = (
            f"{source}: JS/TS conformance needs the optional tree-sitter extra "
            "(pip install 'threelb[js]'); this tool's tags rest on declaration alone."
        )
        fix = "Install threelb[js] to scan this source, or treat the tags as unverified."
    else:
        why = f"{source}: no conformance scanner for this source type; tags rest on declaration."
        fix = "Treat the tags as unverified, or port the tool to a scannable language."
    return Finding(
        code="LT203",
        severity=Severity.LOW,
        title=f"server '{name}' source not scannable — tags unverified",
        detail=why,
        remediation=fix,
    )


def _find_local_source(server: Server, root: Path) -> Path | None:
    """A stdio server's local source file, if its command points at one."""
    if server.transport != "stdio":
        return None
    candidates = list(server.args)
    if server.command:
        candidates.insert(0, server.command)
    for arg in candidates:
        if Path(arg).suffix not in _SCANNABLE_EXTS:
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

    findings.append(_coverage_finding(name, tagged, scan))
    return findings


def _coverage_finding(name: str, tagged: TaggedServer, scan: ScanResult) -> Finding:
    found = legs_str(scan.found_legs, sep=", ", empty="none")
    declared = legs_str(tagged.legs, sep=", ", empty="")
    base = (
        f"{scan.path}: {scan.calls_inspected} call sites inspected; capabilities found "
        f"in code {{{found}}} vs declared {{{declared}}}"
    )

    if scan.complete:
        return Finding(
            code="LT220",
            severity=Severity.INFO,
            title=f"conformance verified for '{name}' (complete coverage)",
            detail=(
                f"{base}. Every import resolved to a known capability or inert stdlib, and "
                "no opaque constructs — the capability set above is exact."
            ),
            remediation="Informational.",
        )

    # Incomplete: name exactly what was left unverified so the result can't be
    # mistaken for a certificate.
    gaps: list[str] = []
    if scan.unfollowed_local:
        gaps.append(
            "unscanned local imports ("
            + ", ".join(sorted(m for m, _ in scan.unfollowed_local))
            + ")"
        )
    if scan.unfollowed_external:
        gaps.append(
            "unfollowed third-party imports ("
            + ", ".join(sorted(m for m, _ in scan.unfollowed_external))
            + ")"
        )
    if scan.opaque:
        gaps.append(f"{len(scan.opaque)} opaque construct(s)")
    return Finding(
        code="LT221",
        severity=Severity.LOW,
        title=f"conformance coverage incomplete for '{name}' — verdict is a lower bound",
        detail=(
            f"{base}, but coverage is partial: {'; '.join(gaps)}. A leg can hide behind any "
            "edge not followed, so the absence of a leg here is NOT proof of its absence, "
            "and a clean result is NOT a conformance certificate. (An LT201 'exceeds tags' "
            "finding, if present, is still authoritative — extra capability is positive "
            "evidence regardless of coverage.)"
        ),
        remediation=(
            "Vendor the local sources so they can be scanned, replace opaque constructs, or "
            "accept the residual gap. Run with --fail-on low to require complete coverage."
        ),
    )
