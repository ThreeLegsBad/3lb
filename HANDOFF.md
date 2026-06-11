# Handoff: Static Rule-of-Two Enforcement for AI Agents ("the linter for the lethal trifecta")

## To the receiving agent (read first)
You are a capable agent like the one that wrote this. Four warnings — they're the failure
modes you're specifically prone to:

1. **Treat this as a hypothesis, not a spec.** Reasoned-but-unverified throughout. It earned
   its conclusions by being challenged repeatedly; challenge them again.
2. **Hold the scope line (§9).** You will feel a pull to do more — every domain, every
   framework, comprehensive coverage. That breadth-as-thoroughness instinct is the documented
   failure mode. One framework, Level 0 first, prove it, then descend levels / widen.
3. **Confidence varies.** §3 (core insight) and §1's CaMeL analysis are strong — the paper was
   read at source. The Rule of Two summary is from Meta's blog + Willison's coverage (read
   Meta's post yourself). SkipLabs remains SECONDHAND press. Market demand (§12.5) is untested.
4. **The rule exists; the tooling doesn't (verify this is still true).** As of June 2026, the
   Agents Rule of Two is published guidance with industry endorsement but no shipped
   enforcement tooling was found. That gap is the entire premise. Re-search before building —
   this conversation was burned once claiming novelty that prior art (CaMeL) had occupied.

**Idea lineage (calibration):** v1: curated-component composition registry ("safer than vibe
coding"). v2: usability+conformance layer around CaMeL, after discovering CaMeL as prior art.
v3: after reading the CaMeL paper at source and finding why it's unadopted — **don't solve
prompt injection at runtime; statically verify the trifecta never co-occurs.** Each pivot kept
the same engine (capability tags + flow rules + conformance) and changed the target.

## Purpose
Handoff of a concept developed and twice-corrected in conversation. Nothing is built except
two throwaway prototypes (Appendix A). Treat as **designed, not implemented**.

---

## 1. Field position (the load-bearing context)

**CaMeL** (Google DeepMind, "Defeating Prompt Injections by Design", arXiv:2503.18813 — read
at source). Runtime defense: a privileged LLM compiles the user query into a restricted-Python
plan; a custom interpreter executes it, tracking every variable derivation and enforcing
per-tool security policies over capability tags. A quarantined LLM with no tool access parses
untrusted data. Results: 77% of AgentDojo tasks solved with provable security vs 84%
undefended; ~2.8× token cost. Code public; no known production adoption ~14 months on.

**Why CaMeL is unadopted** — these reasons define the opportunity:
1. *Architecturally incompatible with reactive agents:* requires plan-first execution; the
   industry builds ReAct loops. "Do what this email says" is unsolvable by design.
2. *Utility and cost tax:* −7 points, ~3× tokens (both shrinking with newer models).
3. *Policy burden:* hand-written Python policies per tool; named by the authors as the burden.
4. *Runtime user fatigue:* high denial rates become constant confirmation prompts.
5. *Ecosystem participation:* tools must assign capability tags; third-party/MCP tools don't.
   The paper cites CHERI: capability systems historically demand full-stack redesign.
6. *Prototype sharp edges:* restricted dialect, no atomicity/rollback, side channels.

**Agents Rule of Two** (Meta, late 2025; endorsed by Willison): concede injection is unsolved;
require agents satisfy **at most two of three properties per session**: (A) process
untrustworthy inputs, (B) access sensitive systems/private data, (C) change state or
communicate externally. Leg C deliberately broader than the original trifecta (covers
destructive writes/payments, not just exfiltration). Framed as a *minimum bar that
deterministically prevents the highest-impact consequences*, not sufficiency. Remedy when a
task needs all three: fresh context per leg, or human supervision.

**The gap (the premise):** Rule of Two exists as guidance — blog posts, Venn diagrams,
architectural advice. No shipped *enforcement tooling* found: nothing that ingests agent
configs, tool manifests, and code, tags the legs, and verifies no session/flow holds all three.

**SkipLabs/Skipper** (secondhand, press): autonomous prompt→service generation, validated for
type-correctness only, ships with external API access and no capability checks. Evidence the
unsecured agent surface is growing; a substrate to check, not a competitor.

## 2. The idea, and the inversion that makes it tractable
**A static analyzer / CI gate / agent-config linter that enforces the Rule of Two**, plus
conformance checking that keeps the tags honest.

The tractability trick is an **inversion**: you do NOT trace what data flows into an agent's
context. You enumerate what *can* flow in — which is declared by the tool manifest — and treat
**possession of a capability as presence of the leg**. An agent session's legs are determined
by its toolset plus its input channel: any tool returning untrusted content (or a public input
channel) ⇒ leg A available; any tool reading sensitive systems ⇒ B; any tool that writes/
sends/pays/posts ⇒ C. Union the legs over the session; all three ⇒ violation. This is
deliberately conservative — "could this session ever hold all three," not "did tainted data
actually reach the send" — and that coarseness buys determinism and zero dataflow analysis.
It is also exactly Meta's framing: the rule is about *properties of a session*, not traces.

Why this inherits CaMeL's deterministic spirit without its six adoption barriers: (1) no
plan-first requirement — it constrains what a context may *hold*, not how execution flows;
(2) zero runtime tax — design-time check; (3) policy surface collapses to three tag types +
one universal rule; (4) fatigue relocates from the runtime user (prompted constantly) to the
design-time engineer (decides once, in review); (5) ecosystem participation reduces to
tagging, with inference supplying tags and conformance verifying them; (6) no interpreter —
the runtime is whatever the team already uses.

## 3. The core insight (unchanged through all versions; build around it)
Forcing data flow through **legible, tagged boundaries** buys security enforcement and
architectural coherence with the same constraint. The v3 corollary: **move the human decision
from runtime to design time** — runtime approval prompts fatigue users into clicking yes; a
gate that makes the engineer restructure once, at review, asks the right person at the right
moment, exactly once.

## 4. Enforcement architecture: four levels (each level's cheapness is purchased by the one above)
Demonstrated end-to-end in the second prototype (Appendix A). Cheapest first; descend a level
only when the coarser level's false positives cost more than the next level's analysis.

- **Level 0 — manifest union check.** Set union of tool legs per session, from config files
  alone. Zero code read, zero tracing. Catches the canonical violations teams ship today
  (Meta's own example: support agent with public chat + CRM + refund/email = A+B+C). This is
  the day-one product and the whole MVP demo.
- **Level 1 — per-context + seam check.** For decomposed systems: each context's union must be
  ≤ 2 legs, AND every field crossing an untrusted→privileged seam must be enum- or
  pattern-constrained — no free text crosses. The *system* may hold all three legs; no single
  *context* may. Analysis is tiny: per-context unions plus a handful of declared seam fields.
  **Principal-selecting field rule (added 2026-06-11):** enum/pattern constraints stop
  instruction smuggling but not identifier swapping — `customer_id: C-[0-9]+` admits *every*
  customer's ID, so a fully injected upstream context can emit a valid-but-wrong ID and aim a
  sanctioned leg-C action at someone else's account. Therefore any field that selects the
  principal or target of a leg-C action (customer ID, recipient, account, repo, channel) must
  NOT cross the seam from the untrusted side at all: the privileged context sources it from
  trusted channel metadata (e.g., the authenticated identity of whoever submitted the ticket)
  or from leg-B data keyed by that metadata. A seam schema with a principal-selecting field
  writable by the untrusted side is a violation. This is relational and statically checkable,
  and it is exactly the hole hand-rolled seams leave open — ship it as a built-in rule.
- **Level 2 — conformance.** Verify each tool's *code* doesn't exceed its *tags* (§7). Local,
  per-tool, bounded — not whole-program tracing.
- **Level 3 — runtime guards at the seams only.** Mechanical, prompt-free enforcement at the
  few design-time-chosen seams: schema validation of the seam struct; leg-C arguments sourced
  from the trusted side (recipient := CRM record, never from untrusted text — the runtime half
  of Level 1's principal-selecting field rule). This is "context-aware runtime policy" reduced
  to its minimum: CaMeL's recipient-diversion attack is defeated by two if-statements,
  *because the levels above forced the architecture into a shape where two if-statements
  suffice*. The fatigue problem came from runtime policy being ambient; at three explicit
  seams it's just input validation.

**Where real tracing lives (and doesn't):** never "all functions flowing into context."
Only (a) per-tool, locally, for conformance, and (b) at declared seams, to verify constraints.
Taint analysis through arbitrary backend code is the classical SAST problem — out of scope.

## 5. What it can and cannot do
- **Deterministically prevents:** the highest-impact injection consequences — exfiltration and
  unauthorized state change — by making the enabling co-occurrence structurally impossible.
- **Does not prevent:** injection harms needing no trifecta — phishing content shown to the
  user, content manipulation. Meta acknowledges this; so must the product.
- **Blind (every version):** semantic correctness, business-logic bugs. Checkable = relational;
  uncheckable = semantic. Say so to users.
- **Conservative by design:** flags flows a context-aware runtime policy might safely permit.
  Right default for a gate; expect a decomposition tax on trifecta-shaped tasks.
- **Load-bearing assumption:** the check is only as true as (a) the tags and (b) the context
  model. A mislabeled tool, or an adapter that models session boundaries wrong, produces a
  silent pass on a vulnerable agent. §§6–8 exist to attack exactly this.

## 6. Units, context semantics, and framework adapters
**"Per function" is the wrong unit.** The trifecta lives in *flows* (code) and *sessions/
contexts* (agents). For agents the sharp version: **the context window is the mixing bowl** —
once untrusted tokens and private data share a context that can invoke a leg-C tool, the
trifecta exists regardless of code factoring. Hence Meta scopes per session and remedies with
fresh contexts.

**Framework adapters** translate each framework's native artifacts (MCP configs, LangChain
bindings, OpenAI Agents SDK definitions…) into the checker's model (contexts, tools, seams).
This is real work because correctness hinges on each framework's **context semantics**, which
the adapter must answer per framework:
- Does a spawned subagent get a *fresh* context (separate unit) or *inherit* the parent's
  (same mixing bowl)?
- Do tool results flow back into the planner's context? (Almost always yes — so a "read-only"
  web tool injects leg A into the *planner's* session.)
- Does **memory persist across sessions**? Persistent memory written during an A+B session and
  read during a B+C session is an undeclared seam — *a trifecta laundered through storage*.
- Where do the framework's native seam mechanisms live (structured outputs, typed handoffs)?

Get these wrong and the checker validates a fiction — unions computed over the wrong units.
**MCP is the strategic luck:** a standardized tool-manifest format becoming the common
substrate; one well-built MCP adapter covers a large, growing share of deployments, and MCP
manifests are exactly Level 0's input. Build that adapter first.

## 7. Tagging and tag inference (hand-tagging must approach zero)
Tag schema: sources {trusted, untrusted}; data {sensitive, not}; sinks {leg C, not}. Nobody
will hand-tag hundreds of tools, so inference supplies tags from layered evidence:
- **Deterministic signals (trust):** OAuth scopes (`gmail.send` ⇒ C), DB connection strings
  (⇒ B), network permissions/domains, schema annotations. Read mechanically.
- **Heuristic signals (trust cautiously):** endpoint patterns (GET to a weather API ⇒ A not C;
  `POST /refunds` ⇒ C); a **known-tools database** (the thousandth team using the standard
  Slack server shouldn't re-derive its tags — this database compounds into an asset).
- **LLM-assisted classification (advisory only):** tags proposed from tool descriptions;
  opinions, never facts.
Design rule: **unknown means dangerous** — un-inferable tools assume all three legs, forcing a
human to tag or remove. Tune for recall over precision: over-flagging costs annoyance;
under-flagging costs the guarantee. Inference *proposes*; conformance *verifies* — inference
without conformance is a guess dressed as a guarantee.
Out of MVP (known-hard): runtime-dependent sensitivity; emergent sensitivity on combination.

## 8. Conformance: AST-based, not regex (the moat's core)
The demo's regex scan fails both ways: false positives (the word `fetch` in a comment) and
trivial evasions (`const f = globalThis["fe"+"tch"]`; `import axios`; the call hidden in an
imported file). Real conformance parses the tool into an **AST** — the code as a tree of
meaning — and walks structure: find call expressions; resolve callees through aliases,
imports, re-exports; classify capability-bearing operations (network ⇒ C/A, filesystem/env ⇒
B, process spawn ⇒ flag); compare the capability set *found in the tree* against the *declared
tags*. Don't build parsers — TypeScript compiler API, Python `ast`, tree-sitter; Semgrep/
CodeQL rules are a legitimate v1 engine.
Honest limits and answers (the recurring theme): dynamic constructs (`eval`, reflection,
runtime-built calls) are unresolvable — treat them as violations *in themselves* (legibility
as a requirement, not a hope) and **report coverage** ("verified 94% of the call graph; 3
sites opaque"). Transitive dependencies (clean tool imports a library that phones home) push
toward dependency-tree scanning plus **sandbox observation** as a complement (run the tool,
watch actual network syscalls — the supply-chain-security pattern; catches what static
analysis structurally can't).

## 9. Build sequence (~6–8 weeks focused solo dev; levels independently shippable)
The trust pipeline orders the work: **adapters** establish what exists; **inference** proposes
what each thing can do; **conformance** verifies it. Distinct failure modes: wrong adapter =
checking fiction; weak inference = wrong inputs; weak conformance = lying tools pass.
1. **Read at source; re-verify the tooling gap** (Meta's post, CaMeL §§3–9, Willison Nov-2025).
2. **MCP adapter** (days — parsing a standard format, plus the context-semantics questions of
   §6 answered for one host).
3. **Level 0 checker + tag inference v0** (weeks — deterministic signals + seed known-tools DB;
   unknown ⇒ all legs).
4. **Level 1**: per-context + seam constraints.
5. **Conformance v0** (the hard weeks — Semgrep-rule-based AST scan; `eval` ⇒ fail; coverage
   reporting).
6. **Break it**: mislabeled tools, cross-context flows, memory laundering, aliased calls,
   ID-swap at the seam (pattern-valid but wrong principal — the principal-selecting field
   rule of §4 must catch it). Then demo on the canonical violation (Meta's support agent)
   including the Level-3 seam guards blocking an injected recipient.
Cut from MVP: multi-framework, runtime enforcement beyond seam guards, infra cross-layer,
sandbox observation (note as v2), the v1 component registry, anything CaMeL-shaped.

## 10. Retrofit / adoption
Detection-first requires *zero* changes to existing agents — point Level 0 at configs, get
violations. Hardening is then per-seam, not per-codebase. The LLM-refactor loop
(characterization tests first, then restructure) applies to decomposing flagged agents. The
tool must self-report coverage rather than green-checking what it couldn't read.

## 11. Business model
The evangelism is pre-done: **Meta wrote the rule, Willison promotes it, security teams cite
it — sell the enforcement.** "The linter for the Rule of Two" is a one-sentence pitch to a
buyer who already believes the rule.
- **Primary:** CI/CD security gate for agent deployments (B2B, per-seat/per-repo); the audit
  trail is the compliance artifact ("prove your agents satisfy the Rule of Two").
- **Supporting:** open-core — open checker + tag schema (security tools need inspectability);
  monetize conformance depth, the known-tools tag database, hosted CI, reporting.
- **Avoid:** runtime enforcement beyond seam guards (CaMeL's territory and barriers),
  app-builder competition, generic SAST positioning.
- The buyer pays for the guarantee; conformance is the invoice line; inference quality and
  violation UX are the adoption moat that keeps it installed.

## 12. Risks (current honest set)
1. **Platform absorption — still the biggest.** Meta wrote the rule; Meta or the agent
   platforms could ship the linter. Survival: cross-platform coverage, conformance depth, the
   compounding known-tools database, independent-auditor positioning. Short half-life; speed.
2. **Tag honesty + adapter fidelity.** Mislabeled tools or mis-modeled context semantics
   (e.g. unnoticed memory laundering) ⇒ silent false pass. Conformance and adapter rigor are
   the answers; both are unbuilt. If conformance proves intractable, the product is a
   Venn-diagram prettifier.
3. **Decomposition tax rejection.** If flagged teams find restructuring too expensive, they
   override the gate. Counter: seam-fix suggestion quality, and Level 3 making the
   restructured version cheap to secure (two if-statements, not a policy engine).
4. **Coverage honesty.** Non-trifecta harms pass through; semantic bugs invisible.
   Overclaiming destroys the trust the product depends on.
5. **Unverified demand.** Whether "prove the Rule of Two holds" is budgeted pain is untested.
   The rule's industry currency is encouraging evidence, not a purchase order.

## 13. Assessment
Across three versions the idea kept its engine and got a progressively better target; v3 also
got a concrete, layered architecture where the cheapest level is independently shippable and
already demonstrates on the industry's own canonical example. Everything hinges on (a)
conformance being tractable (AST + coverage honesty makes this look achievable, not assured),
(b) adapter context-semantics being right per framework, (c) seam-fix UX good enough that
teams restructure instead of overriding, (d) winning the race against platform absorption.
All testable in weeks. Verdict: **the best target and the smallest build this idea has had —
pursue fast and cheap; let Level 0 ship early and conformance be the thing that proves or
kills it.**

## 14. First actions
1. Re-verify the gap: search for shipped Rule-of-Two / trifecta enforcement tooling. If found,
   reassess.
2. Read at source: Meta's post, CaMeL §§3–9, Willison's Nov-2025 roundup.
3. Build §9 steps 2–5 on MCP; break it yourself before showing anyone (§9 step 6).
4. In parallel, market-test with teams deploying agents, using Meta's support-agent example as
   the opener — it is the canonical violation and every support-agent team is living it.

---

### Appendix A: the throwaway prototypes (illustrative only; not foundations)
**Prototype 1 (composition validator):** Zod schema + 3 rules including upstream graph
traversal; rejected an unsafe composition across all rule families, passed the corrected one;
a sealed-pipeline class demo showed a child class provably unable to bypass parent
sanitization.
**Prototype 2 (four-level demo, `levels-demo.mjs`):** all four levels of §4 running in ~120
lines — Level 0 flagged the canonical support-bot (A+B+C) from its manifest alone; Level 1
passed the decomposed triage/resolve split with enum/pattern seams; Level 2 caught a tool
declaring `{B}` whose source phones home (undeclared C — "tool is lying"); Level 3 blocked an
injected `reply_to` and an injected free-text category at the seam, mechanically, while the
legitimate ticket sailed through with the recipient sourced from the CRM record. The fact
that the full conceptual stack demonstrates in 120 lines is the argument that the estimate is
honest; the real work it elides is §§6–8 (adapters, inference, AST conformance).
