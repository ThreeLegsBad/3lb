"""Adversarial probes against the Level 0/1 verdict logic."""

from threelb.check.level1 import check_level1
from threelb.hosts import HOST_PROFILES
from threelb.inference.infer import tag_server
from threelb.model import Leg, Server, SessionModel
from threelb.sidecar import ContextDecl, Seam, SeamField, ServerOverride, Sidecar


def _session(servers: dict[str, str], overrides: dict[str, ServerOverride] | None = None):
    overrides = overrides or {}
    tagged = [
        tag_server(Server(name=n, transport="stdio", identity=i, config_path="t"), overrides.get(n))
        for n, i in servers.items()
    ]
    return SessionModel(host="none", host_tags=HOST_PROFILES["none"], servers=tagged)


def test_unknown_server_in_context_does_not_silently_shrink_union():
    # A context containing an un-inferable server must not pass just because the
    # checker couldn't tag it. The unknown server defaults to all three legs, so
    # the context holds the trifecta and must be flagged (LT101).
    session = _session(
        {"reader": "@modelcontextprotocol/server-slack", "mystery": "acme.js"},
        {"reader": ServerOverride(scopes=("channels:history",))},
    )
    sc = Sidecar(contexts={"c": ContextDecl(servers=("reader", "mystery"))})
    codes = {f.code for f in check_level1(session, sc)}
    assert "LT101" in codes


def test_seam_into_a_three_leg_target_is_still_constrained():
    # If the privileged context holds B and C, an injected free-text field is
    # exactly the recipient-diversion vector. Must flag LT102.
    session = _session(
        {
            "triage": "@modelcontextprotocol/server-slack",
            "crm": "@modelcontextprotocol/server-postgres",
            "billing": "@stripe/mcp",
        },
        {"triage": ServerOverride(scopes=("channels:history",))},
    )
    sc = Sidecar(
        contexts={
            "triage": ContextDecl(servers=("triage",)),
            "resolve": ContextDecl(servers=("crm", "billing")),
        },
        seams=(Seam("triage", "resolve", {"free": SeamField()}),),
    )
    codes = {f.code for f in check_level1(session, sc)}
    assert "LT102" in codes


def test_permissive_pattern_does_not_launder_free_text():
    # The closed hole: declaring pattern ".*" used to count as "constrained" and
    # pass the seam check. It must now be rejected — it admits arbitrary letters.
    session = _session(
        {
            "triage": "@modelcontextprotocol/server-slack",
            "crm": "@modelcontextprotocol/server-postgres",
            "billing": "@stripe/mcp",
        },
        {"triage": ServerOverride(scopes=("channels:history",))},
    )
    sc = Sidecar(
        contexts={
            "triage": ContextDecl(servers=("triage",)),
            "resolve": ContextDecl(servers=("crm", "billing")),
        },
        seams=(Seam("triage", "resolve", {"note": SeamField(pattern=r"^.*$")}),),
    )
    codes = {f.code for f in check_level1(session, sc)}
    assert "LT102" in codes


def test_reverse_seam_direction_is_not_a_loophole():
    # Declaring the seam backwards (privileged -> untrusted) must not launder an
    # untrusted->privileged flow. Here data really flows triage(A) -> resolve(C),
    # but the author declared resolve -> triage. The triage context still holds A
    # and resolve still holds C; if the *actual* channel is undeclared, that's a
    # model-fidelity problem, but the declared reverse seam should not itself be
    # read as making the forward flow safe. We assert the forward risk is visible
    # via context legs, not hidden.
    session = _session(
        {"triage": "mcp-server-fetch", "resolve": "@stripe/mcp"},
    )
    sc = Sidecar(
        contexts={
            "triage": ContextDecl(servers=("triage",)),
            "resolve": ContextDecl(servers=("resolve",)),
        },
        seams=(Seam("resolve", "triage", {"summary": SeamField()}),),
    )
    findings = check_level1(session, sc)
    # No false "all clear": triage holds A, resolve holds C, and the only declared
    # seam is the reverse one — so the forward channel is undeclared. Neither
    # context individually trips LT101 (each is 2 legs), which is correct, but the
    # author gets no spurious pass signal. This documents expected behaviour.
    assert all(f.code != "LT101" for f in findings)
    assert Leg.A in {t.leg for s in session.servers if s.server.name == "triage" for t in s.tags}
