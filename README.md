# 3lb

**Two legs good, three legs bad.** A CI linter that enforces the
[Agents Rule of Two](https://ai.meta.com/blog/practical-ai-agent-security/) over agent
configs and MCP manifests.

Prompt injection is unsolved. The highest-impact consequences — data exfiltration,
unauthorized actions — all require one session to combine three capabilities:

- **A** — processes untrustworthy inputs
- **B** — accesses sensitive systems or private data
- **C** — changes state or communicates externally

`3lb` reads your MCP config, tags each server's legs, and fails CI if a single context
can ever hold all three. No runtime tax, no dataflow tracing: possession of a capability
is presence of the leg.

## Quickstart

```console
$ uv tool install threelb   # or run from a checkout: uv run 3lb
$ 3lb check                 # discovers .mcp.json in the current directory
```

The canonical violation — a support agent with public chat + CRM + refunds:

```text
.mcp.json  (host: none)
  helpdesk   @modelcontextprotocol/server-slack      legs:A,B,C  [known-db]
  crm        @modelcontextprotocol/server-postgres   legs:B      [known-db]
  billing    @stripe/mcp                             legs:B,C    [known-db]

  [CRITICAL] LT001: session holds the full trifecta
    fix: Split into contexts so no single context holds all three legs...
```

Exit code 1; the gate holds. Exit codes: 0 pass, 1 findings at/above `--fail-on`
(default `high`), 2 config error.

## Making it pass

Both fixes are declared in a `.3lb.json` sidecar next to your MCP config
(see `fixtures/` for complete working examples). The sidecar sits beside the config by
default; `--sidecar PATH` points at one kept elsewhere — useful when the config lives
somewhere you can't drop a file beside it, like `~/.claude.json`:

```console
$ 3lb check .mcp.json --sidecar ./policy/notion-readonly.3lb.json
```

**1. Scope credentials.** A read-only Slack token sheds leg C — declare its OAuth
scopes and legs are derived per scope instead of worst-case:

```json
{ "servers": { "helpdesk": { "scopes": ["channels:history", "channels:read"] } } }
```

**2. Decompose into contexts.** The *system* may hold all three legs; no single
*context* may. Declare the split and the seam between them:

```json
{
  "contexts": {
    "triage":  { "servers": ["helpdesk"] },
    "resolve": { "servers": ["crm", "billing"] }
  },
  "seams": [{
    "from": "triage", "to": "resolve",
    "fields": {
      "category":  { "enum": ["refund", "replacement", "escalate", "info"] },
      "ticket_id": { "pattern": "^TKT-[0-9]+$" }
    }
  }]
}
```

Seam rules on every untrusted→privileged crossing: **no field may carry attacker-chosen
letters** (letters are the carrier of prompt injection — deny them and the attack has no
medium), and **no principal-selecting field at all** — `^C-[0-9]+$` stops instruction
smuggling but admits every customer's ID, so an injected upstream context could aim a
sanctioned action at someone else's account. Principals come from trusted channel
metadata on the privileged side, never across the seam.

A field is injection-safe three ways, increasingly permissive:

- **`enum`** — a finite set you wrote.
- **`charset`** — a vetted letter-free alphabet (`digits`, `decimal`, `uuid`, `date`,
  `datetime`, `bool`), optionally with `maxLength`. Far more permissive than an enum
  (unbounded numeric IDs, dates) yet still carries no words. `base64`/`hex`/`slug` are
  *not* vetted — they encode arbitrary bytes or contain letters.
- **`pattern`** — an anchored (`^…$`) regex whose *variable* positions admit no letters.
  Fixed literal letters are fine (`^TKT-[0-9]+$` is safe — the attacker can only vary the
  digits); a letter-admitting class, wildcard, or negation is not (`^[A-Z]+$`, `^.*$`).

Two honest caveats: this is *prompt*-injection safety, not SQL/shell (the privileged tool
still validates its own inputs); and a length bound alone is not safety — instructions can
be terse, so constrain the alphabet. Note there is no "few letters are fine" middle ground:
bounded letter runs restring across delimiters (`IGN-ORE` reads as `IGNORE`), so any
attacker-chosen letters are unsafe.

For genuinely free-form fields (a name, a subject) that no constraint can make safe, source
them from trusted leg-B data instead, or mark the field **`useAsData`** — an asserted
promise that the privileged side treats the value as inert (stored/displayed, never spliced
into a tool argument or model prompt). 3lb can't verify that, so the field passes *labelled*
(LT107, low) rather than *certified* — the same coverage-honesty stance as declared scopes.

## Findings

| Code  | Severity | Meaning |
|-------|----------|---------|
| LT001 | critical | Session holds the full trifecta (high if leg C is side-channel only) |
| LT002 | medium   | Host built-ins complete the trifecta (inherent to e.g. coding agents) |
| LT003 | high     | Trifecta contingent on untagged servers — tag or remove, no restructure needed |
| LT004 | high     | A single server is itself a trifecta — scope its credential or split it |
| LT010 | medium   | Un-inferable server assumed to hold all three legs |
| LT011 | low      | Heuristically tagged server — verify |
| LT012 | medium   | Server persists state across sessions (laundering hazard) |
| LT013 | low      | Legs derived from declared scopes — an unverified claim about the live token |
| LT020 | info     | Two legs: the session's capability budget |
| LT100 | high     | Decomposition model doesn't match the config |
| LT101 | critical | A declared context holds the full trifecta |
| LT102 | high     | A seam field is not injection-safe (free text, permissive pattern, or unvetted charset) |
| LT103 | high     | Principal-selecting field crosses from the untrusted side |
| LT107 | low      | Free-text seam field passes on an unverified `useAsData` confinement assertion |
| LT104 | high     | Shared persistent store launders the trifecta between passing contexts |
| LT105 | medium   | Server outside the declared decomposition |
| LT201 | critical | Tool's code exceeds its tags — the tool is lying, every pass is void |
| LT202 | high     | Opaque constructs (`eval`, dynamic import) or unparseable source |
| LT203 | low      | Source not scannable — tags rest on declaration alone |
| LT220 | info     | Conformance verified — complete coverage, capability set is exact |
| LT221 | low      | Conformance coverage incomplete — unfollowed edges, verdict is a lower bound |

Tag inference is layered: a known-tools database (deterministic), connection-string and
credential-env signals, name heuristics (cautious), and **unknown means dangerous** —
an un-inferable server is assumed to hold all three legs until a human tags it.

The known-tools database is a **pluggable data source**, not data baked into the engine.
The open seed ships in the package; a curated capability **feed** (a JSON file) can be
layered over it with `--registry feed.json`, where feed entries override the seed:

```console
$ 3lb check .mcp.json --registry ./verified-feed.json
```

This keeps the open/commercial seam clean — open seed today, a swappable verified feed
tomorrow — behind one interface the checker never has to know the source of.

## Enforcement: confining a server to its legs (`3lb sandbox`)

Detection tells you a context *can* hold a leg. The sandbox tier *removes* the leg by
running the MCP server's subprocess under an OS sandbox — so it no longer matters what the
code, its dependencies, or their C extensions would do. If leg C is not allowed, the kernel
refuses outbound connections; a dependency that tries to phone home simply cannot. The
declared/allowed leg set becomes the allowlist, which makes an otherwise-gameable
declaration **self-enforcing**.

```console
$ 3lb sandbox --self-test          # prove egress is actually blocked on this host
sandbox self-test (sandbox-exec): egress BLOCKED ✓

$ 3lb sandbox .mcp.json            # show the confined launch for each stdio server
  billing   allow=B  remove=C
      - leg C removed: outbound network denied by the kernel (provable).
```

Honest scope, mirroring the legs: **leg C** (egress) is removed *provably* — a blocked
connect is a kernel fact, verified by `--self-test`. **Leg B** is reduced best-effort
(secret env vars dropped, credential paths denied). **Leg A** is *not* removable — it is the
tool's input, not a resource the OS can revoke. Backends: bubblewrap (Linux), sandbox-exec
(macOS). One caveat the sandbox can't fix: if a confined context's *output* flows back into
a context that still has network, the egress just moved one hop — confinement is only sound
when the context boundaries are real (which is what Level 1 checks).

## What this does and doesn't catch

It deterministically reduces the highest-impact injection consequences by making the
enabling co-occurrence structurally impossible. It does **not** catch harms needing no
trifecta (phishing content shown to a user) or semantic/business-logic errors ("was
this refund warranted?"). Tag honesty is verified where the code is readable: local
Python tool sources are AST-scanned and a tool whose code exceeds its tags fails the
gate (LT201) — but npm/remote servers and JS/TS sources are not scanned in v0; they are
reported as unverified rather than silently passed. Declared scopes and declared
contexts are trusted claims; keep them honest.

Conformance follows **local (intra-repo) imports**: real servers wire tools in an entry
file and put the capability in helper modules one import away, so the entry file alone
often shows nothing. The scanner crawls local imports (cycle-guarded, bounded) and merges
what they hold — so a network call two hops down still surfaces. **Third-party** imports
are still not followed (that needs dependency/sandbox analysis) and are counted as
unfollowed edges, so coverage stays honestly incomplete when a tool leans on external SDKs.

Known v0 conformance limits (probed in `tests/test_adversarial.py`, reported by the
scan rather than hidden): third-party dependencies are not followed (a clean tool that
imports a library which phones home — sandbox observation is the v2 answer); `eval`,
`exec`, `new Function`, and dynamic import/require are unresolvable and flagged opaque
rather than guessed at; and only local sources are scanned — Python via the stdlib AST,
JavaScript/TypeScript via tree-sitter with the optional extra
(`pip install 'threelb[js]'`; without it JS/TS sources are reported unverified, not
silently passed). npm packages fetched at runtime are still not followed — the package
on disk at scan time is not provably the package that runs. Crucially the scan does not
pretend
otherwise: a tool's capability set is a *lower bound*, and any import it couldn't
follow (third-party packages, unscanned local files) is counted and named in the
coverage finding. A result is reported as **verified** (LT220) only when every edge
resolved to a known capability or inert stdlib with no opaque constructs; anything less
is **incomplete** (LT221) and explicitly not a certificate. Run `--fail-on low` to
require complete coverage. Aliased imports, `from os import environ`,
and `from … import` of network symbols are caught — the import site is the signal, so
renaming at the use site does not evade. Undeclared channels between contexts (including
a seam declared in the wrong direction) are invisible to a static checker — that is the
adapter-fidelity assumption, not a bug to patch.

## Prior art and credits

`3lb` implements ideas it did not invent — its contribution is the *enforcement tooling*:

- **The Agents Rule of Two** — the "at most two of the three properties per session" rule —
  is [Meta's](https://ai.meta.com/blog/practical-ai-agent-security/) (2025). 3lb enforces it.
- **The "lethal trifecta"** framing and name are
  [Simon Willison's](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) (2025).
- The deterministic capability-tagging lineage draws on **CaMeL** — *Defeating Prompt
  Injections by Design* ([Debenedetti et al., arXiv:2503.18813](https://arxiv.org/abs/2503.18813),
  Google DeepMind). 3lb is the static, design-time inverse of CaMeL's runtime approach:
  rather than tracking data flow during execution, it verifies at review time that the
  trifecta can never co-occur in a context.

The rule, the trifecta, and the capability-security lineage are theirs; the MCP adapter,
tag inference, seam injection-safety analysis, conformance scanners, and sandbox tier are
this project's.

## Development

```console
$ uv sync
$ uv run pytest
$ uv run ruff check . && uv run ruff format --check . && uv run pyright
```

## License

Source-available under the [Functional Source License](LICENSE)
(**FSL-1.1-Apache-2.0**): you can read, modify, and use it freely for any purpose
except offering a competing commercial product or service. Each release converts to
Apache-2.0 two years after publication. This is *source-available*, not OSI "open
source" — the engine is fully inspectable (a security tool you can't audit isn't worth
trusting), while the hosted service and verified registry feed remain the commercial layer.
