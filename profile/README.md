# Spectrum Web Co — the USSR Toolkit

**One operator. One agent hub. A toolkit for running serious software
programmes as finite-state machines — planned before they're built, gated
before they merge, and remembered after they ship.**

This is the long-form home of the **USSR Toolkit**: five tools built by
Spectrum Web Co in Sydney, bound together by Core (gsd-pstack) and, since
2026-12-08, by a single agent hub. It exists because long-running autonomous
work — sessions of hours to days — fails in predictable ways: context rots,
claims outrun evidence, and "done" stops meaning done. The Toolkit is the
machinery that keeps it honest.

![Toolkit architecture: agents, layers, models, users](diagrams/architecture.svg)

## Who it's for

- **The operator** (one human): sets each task, holds the human gates, and
  answers decisions one at a time — everything else is the machines' job.
- **The agents and bots**: Muse (the default hub), Omp, the Actions bots, and any
  other agent that speaks the Core surfaces, under the stack's own discipline.
- **Anyone building agent systems** who needs the unglamorous parts —
  planning, memory, sandboxes, gates, receipts — to actually work together.

## How it works — the GSPL loop

Every programme in the stack runs as a **Graph State Phase Loop**: a finite
state machine walked phase by phase. A prompt is uplifted into an XML spec
and a Graph of Thought; the graph becomes phases; phases become tracked
issues; each plan is executed, verified against receipts, gated, and recorded
into memory — where it steers the next loop.

![The GSPL loop](diagrams/gspl-loop.svg)

![Review gate: PR to main](diagrams/review-gate.svg)

*As of 2026-12-08: the loop is the working method of every active programme
in this org (FSM programmes, the KB programme, this very page's programme).*

## The components

### Ultrathink — the planning layer

![Ultrathink](diagrams/component-ultrathink.svg)

Ultrathink rewrites a raw prompt into a dense XML-tagged specification plus a
Graph of Thought, through a client-answered planning loop: the server poses
each stage (uplift → graph → per-node Tree-of-Thought branches → critique →
synthesis), the agent answers, and the plan is assembled from evidence, not
vibes. Its tracking gateway materialises plans as Linear issues with
sub-issues, mirrored in Notion. Ultrathink authors the **Loop Contract** —
the reference semantics the rest of the stack's FSMs conform to.

*As of 2026-12-08: LIVE — 9 connector tools at parity with the Omp surface;
the FSM programme completed 10/10 phases merged. Honest limits, on the
record: its Release-Train anchor leg has run dry-run only (the first live
Solana devnet submit awaits the operator's authorisation), and its
production-plane stamps read "unreported" until the Mac embedding plane is
provisioned.*

### Substrate — the memory fabric

![Substrate](diagrams/component-substrate.svg)

Substrate is the unified memory fabric between all agents and the operator:
a Postgres coordination index (sessions, the shared HTIL bus, an
event-driven **work-order queue** with first-claim-wins semantics), an
append-only hash-chained ledger (GreptimeDB), a derived memory graph
(Hindsight), a LightRAG knowledge base over the projects' curated corpora,
and Solana devnet anchors that carry roots and counts only. It ingests the
projects' planning state so file relationships mirror project state.

*As of 2026-12-08: LIVE in production (89 MCP tools at operator parity,
including the queue's five) — the two-claimant queue proof passed on the
production deployment. Its FSM programme completed 10/10. The KB programme
is mid-flight: corpora for the five corpus-less projects are being built
(Wave 3) after a forensic found only Substrate itself curated.*

### Swarm — graph engineering & subagents

![Swarm](diagrams/component-swarm.svg)

Swarm decomposes work into tracked task graphs: a **workpool** layer turns a
brief into a subtask DAG run in parallel scheduler waves, with Ed25519-signed
assignments (only the orchestrator may assign) and signed gate verdicts —
proofs checked, not asserted. The effects stay Python (the oracle); Rust
crates serve through a PyO3 native module. Swarm steers the host's subagents;
it never spawns behind the host's back.

*As of 2026-12-08: LIVE — 12 connector tools at parity, including signed
assignments and gate verdicts. Its FSM programme completed 10/10; the
workpool upgrade programme is in flight — its first PRs have merged
(#120 the workpool layer, #123 the caller sync carrying swarm's four
repo-law policy deltas), and the policy failure that briefly held the
queue is extinguished on main.*

### Realm — persistent sandboxes

![Realm](diagrams/component-realm.svg)

Realm gives every project a persistent sandbox: runtimes and worktrees
reconciled against finite states, a per-graph JSONL event log as the source
of truth, checkpoints, and secure attach via rcap2 UCAN + SIWS. Its workspace
rule is fail-closed — a workspace root that isn't root-owned is refused, and
the refusal is by design.

*As of 2026-12-08: LIVE — 36 connector tools (MCP + ACP), blocked list
empty; anchor publish is admitted but deliberately unexercised (first live
submit awaits the same operator authorisation as Ultrathink's anchor leg).
Its FSM programme is the one stack programme not yet run — it starts on the
operator's word, and the Release Train holds 3 of 4 closeout leaves until it
does.*

### Core (gsd-pstack) — GSD-Core and pstack, one entry point

![How the two plugins compose](diagrams/core-gsd-pstack.svg)

**GSD-Core** owns the outer loop (milestones, roadmaps, phases, `.planning/`
state on disk; discuss is the only question layer; plan-checker and UAT are
the only gates). **pstack / poteto-mode** executes inside each plan.
They are now one plugin set, **Core (gsd-pstack)**: `/gsd-poteto` and the python
subcommands run both through one dispatcher, and every programme here runs that
way. Details: [docs/core-gsd-pstack.md](../docs/core-gsd-pstack.md). Parts: [GSD-Core](../docs/component-gsd-core.md) · [pstack](../docs/component-pstack.md) · [python layer](../docs/component-python-layer.md).
**token-optimisation** keeps the context lean enough for sessions that run
for days.

*As of 2026-12-08: GSD-Core v1.24.0 and pstack v0.15.51 are installed in the
Muse environment with the combined-mode wiring verified byte-identical
through the latest update.*

## Bots, agents and models — Muse is the default hub, not the only one

![Provider hierarchy: exhaustion-only, fail-closed](diagrams/provider-hierarchy.svg)

Until December 2026 this stack ran inside Omp. It now runs in **Muse**:
the operator directed that the four tools be connected *the same way they
work on the VPS for Omp*, with Muse as the Omp replacement — and parity was
proven tool-by-tool, not asserted (Ultrathink 9, Swarm 12, Substrate 89,
Realm 36 tools; the same server-side gates Omp faces, including the refusals).

Bot-agnostic by construction: any agent that speaks the Core surfaces attaches to
the same layers, and the models are an ordered tier list (`provider_order`), not a
fixed pair.

## What makes it special

- **Receipts or it didn't happen.** Every claim of completion cites a
  command and its exit code. No receipt, not done.
- **Gates that can't be talked down.** Reviews score from evidence; a red
  gate stops the loop. Checks are never weakened to pass.
- **Built ≠ wired ≠ live.** Status is reported in those three words,
  distinctly — this page follows the same rule, which is why chapters carry
  as-of lines and honest limits.
- **Human gates stay human.** Licenses, merges of record, live money, first
  anchors: the operator decides, the machines prepare.
- **Memory that outlives the session.** State lives in files, ledgers and
  graphs — a programme can be interrupted for a week and resumed from its
  own record.

## The estate

| Repo | What it is |
| --- | --- |
| [`ultrathink`](https://github.com/swcstudiospace/ultrathink) | The planning layer + tracking gateway |
| [`substrate`](https://github.com/swcstudiospace/substrate) | The memory fabric |
| [`swarm`](https://github.com/swcstudiospace/swarm) | Graph engineering & subagents |
| [`realm`](https://github.com/swcstudiospace/realm) | Persistent sandboxes |
| [`OmpOS`](https://github.com/swcstudiospace/OmpOS) | Autonogrammer — the desktop agent app built on this stack |
| [`.github`](https://github.com/swcstudiospace/.github) | The org's CI/CD home: Code Actions (Muse is the default bot), templates, this profile |

All AGPL-3.0. Automation: the **Code Actions** platform, bot-agnostic (Muse is the default bot; see the
`.github` repo README) — a review gate that merges only at a genuine 5/5
with green CI, and a growing catalogue of guarded actions.

*This page is maintained by the .github Upgrade Programme (Linear P-SPE-15).
Chapter as-of lines are refreshed when the state they describe changes;
diagrams are generated by `profile/diagrams/make_diagrams.mjs` (`node profile/diagrams/make_diagrams.mjs`).*
