from threelb.check.level1 import check_level1
from threelb.hosts import HOST_PROFILES
from threelb.inference.infer import tag_server
from threelb.model import Finding, Server, SessionModel, Severity
from threelb.sidecar import ContextDecl, Seam, SeamField, ServerOverride, Sidecar

SLACK = "@modelcontextprotocol/server-slack"
POSTGRES = "@modelcontextprotocol/server-postgres"
STRIPE = "@stripe/mcp"
MEMORY = "@modelcontextprotocol/server-memory"

READONLY_SLACK = ServerOverride(scopes=("channels:history", "channels:read"))


def _session(servers: dict[str, str], overrides: dict[str, ServerOverride] | None = None):
    overrides = overrides or {}
    tagged = [
        tag_server(
            Server(name=name, transport="stdio", identity=ident, config_path="test"),
            overrides.get(name),
        )
        for name, ident in servers.items()
    ]
    return SessionModel(host="none", host_tags=HOST_PROFILES["none"], servers=tagged)


SUPPORT_SERVERS = {"helpdesk": SLACK, "crm": POSTGRES, "billing": STRIPE}
SUPPORT_CONTEXTS = {
    "triage": ContextDecl(servers=("helpdesk",)),
    "resolve": ContextDecl(servers=("crm", "billing")),
}
GOOD_SEAM = Seam(
    source="triage",
    target="resolve",
    fields={
        "category": SeamField(enum=("refund", "replacement", "escalate", "info")),
        "ticket_id": SeamField(pattern=r"^TKT-[0-9]+$"),
    },
)


def _codes(findings: list[Finding]) -> dict[str, Severity]:
    return {f.code: f.severity for f in findings}


def test_decomposed_support_agent_passes():
    session = _session(SUPPORT_SERVERS, {"helpdesk": READONLY_SLACK})
    sc = Sidecar(contexts=SUPPORT_CONTEXTS, seams=(GOOD_SEAM,))
    codes = _codes(check_level1(session, sc))
    assert not {"LT100", "LT101", "LT102", "LT103", "LT104", "LT105"} & set(codes)


def test_context_holding_trifecta_is_critical():
    session = _session(SUPPORT_SERVERS)  # unscoped slack: A+B+C in triage
    sc = Sidecar(contexts=SUPPORT_CONTEXTS, seams=(GOOD_SEAM,))
    codes = _codes(check_level1(session, sc))
    assert codes["LT101"] == Severity.CRITICAL


def test_free_text_field_on_trust_crossing_seam():
    seam = Seam(source="triage", target="resolve", fields={"notes": SeamField()})
    session = _session(SUPPORT_SERVERS, {"helpdesk": READONLY_SLACK})
    sc = Sidecar(contexts=SUPPORT_CONTEXTS, seams=(seam,))
    codes = _codes(check_level1(session, sc))
    assert codes["LT102"] == Severity.HIGH


def test_principal_selecting_field_flagged_even_when_constrained():
    seam = Seam(
        source="triage",
        target="resolve",
        fields={"customer_id": SeamField(pattern=r"^C-[0-9]+$", selects_principal=True)},
    )
    session = _session(SUPPORT_SERVERS, {"helpdesk": READONLY_SLACK})
    sc = Sidecar(contexts=SUPPORT_CONTEXTS, seams=(seam,))
    findings = check_level1(session, sc)
    by_code = {f.code: f for f in findings}
    assert by_code["LT103"].severity == Severity.HIGH
    assert "trusted channel metadata" in by_code["LT103"].remediation
    assert "LT102" not in by_code  # constrained, so not a free-text violation


def test_free_text_passes_labelled_with_use_as_data():
    # The escape hatch: a genuinely free-form field passes as LOW (unverified
    # confinement), not the HIGH block, but is never silently certified.
    seam = Seam(source="triage", target="resolve", fields={"subject": SeamField(use_as_data=True)})
    session = _session(SUPPORT_SERVERS, {"helpdesk": READONLY_SLACK})
    sc = Sidecar(contexts=SUPPORT_CONTEXTS, seams=(seam,))
    codes = _codes(check_level1(session, sc))
    assert codes["LT107"] == Severity.LOW
    assert "LT102" not in codes


def test_use_as_data_is_ignored_when_field_is_already_safe():
    # An enum field is certified safe; useAsData adds nothing and shouldn't
    # downgrade it to the unverified-confinement note.
    seam = Seam(
        source="triage",
        target="resolve",
        fields={"category": SeamField(enum=("refund", "info"), use_as_data=True)},
    )
    session = _session(SUPPORT_SERVERS, {"helpdesk": READONLY_SLACK})
    sc = Sidecar(contexts=SUPPORT_CONTEXTS, seams=(seam,))
    codes = _codes(check_level1(session, sc))
    assert "LT107" not in codes
    assert "LT102" not in codes


def test_seam_between_trusted_contexts_is_unchecked():
    # resolve -> resolve direction: source has no leg A, so constraints don't apply
    seam = Seam(source="resolve", target="triage", fields={"summary": SeamField()})
    session = _session(SUPPORT_SERVERS, {"helpdesk": READONLY_SLACK})
    sc = Sidecar(contexts=SUPPORT_CONTEXTS, seams=(seam,))
    codes = _codes(check_level1(session, sc))
    assert "LT102" not in codes


def test_shared_persistent_store_launders_trifecta():
    servers = {"helpdesk": SLACK, "billing": STRIPE, "memory": MEMORY}
    contexts = {
        "triage": ContextDecl(servers=("helpdesk", "memory")),  # A+B (+memory B,C... )
        "resolve": ContextDecl(servers=("billing", "memory")),
    }
    session = _session(servers, {"helpdesk": READONLY_SLACK})
    sc = Sidecar(contexts=contexts)
    findings = check_level1(session, sc)
    lt104 = next(f for f in findings if f.code == "LT104")
    assert lt104.severity == Severity.HIGH
    assert "laundered" in lt104.detail


def test_unassigned_server_and_unknown_reference():
    session = _session(SUPPORT_SERVERS, {"helpdesk": READONLY_SLACK})
    sc = Sidecar(
        contexts={
            "triage": ContextDecl(servers=("helpdesk", "ghost")),
            "resolve": ContextDecl(servers=("crm",)),  # billing unassigned
        }
    )
    codes = _codes(check_level1(session, sc))
    assert codes["LT100"] == Severity.HIGH
    assert codes["LT105"] == Severity.MEDIUM


def test_invalid_seam_pattern_is_a_model_error():
    seam = Seam(source="triage", target="resolve", fields={"x": SeamField(pattern="[")})
    session = _session(SUPPORT_SERVERS, {"helpdesk": READONLY_SLACK})
    sc = Sidecar(contexts=SUPPORT_CONTEXTS, seams=(seam,))
    codes = _codes(check_level1(session, sc))
    assert codes["LT100"] == Severity.HIGH
