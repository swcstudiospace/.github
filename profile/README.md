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

*Figure: Agents, layers, models, users.*

<details>
<summary>Text description of this diagram</summary>

Read top-down in design order: Agent/Bot → Layer → Models → User. Any agent or bot can drive the Toolkit.

- 1 · AGENT / BOT — what asks for work
- Muse · Omp · Actions bots · Other agents
- Omp replacement · VPS · harness with Task subagents · review · triage · fix loops · Cursor · Claude Code · Grok
- bot: muse-code-review[bot] · installed in Actions as a CLI · self-hosted vps runner · any MCP or CLI host
- 2 · LAYER — Core (gsd-pstack) and the USSR Toolkit services
- GSD-Core · outer loop · pstack · poteto-mode · /gsd-poteto + subcommands
- milestones · roadmap · phases · execution inside each plan · one entry point, both plugins
- .planning/ state on disk · workers · waves · ralph loops · runner.py over tools.json
- Ultrathink · Substrate · Swarm · Realm · Review gate
- planning layer · memory fabric · task graphs · waves · persistent sandboxes · org Actions: 5/5
- prompt → spec + graph · ledger · memory · KB · signed gate verdicts · checkpoints · attach · + green CI · humans
- 3 · MODELS — exposed through the exhaustion-only provider hierarchy
- Tier 1 · Muse · Tier 2 · Qwen · Tier 3 · OpenRouter · More models
- muse-ember-1.1 (default) · qwen4-max (default) · meta/muse-ember-1.1:free · new provider = probe +
- preflight: muse usage · classified on first call · HTTP 402 / 429 · quota text · classifier + tier order
- 4 · USER — the operator and the human gates (HITL decisions flow back up)
- Operator · Human gates
- sets intent · answers HITL · merge of record · deploys
- reads the verdict and the PR · deletes · licences · money
- Versions and counts: profile record (2026-12-08) and Core skill text (2026-12-15). Not re-verified live.

</details>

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

*Figure: The GSPL loop: one phase, end to end.*

<details>
<summary>Text description of this diagram</summary>

uplift, decompose, execute, verify, gate, record: one pass per phase; state lives in files, not chat

- prompt → XML spec · phases and plans · poteto-mode · tests · receipts · review 5/5 and · memory and ledger
- graph of thought · tracked issues · inside each plan · exit codes, · green CI, or a · state for the
- not claims · human gate · next loop
- repeats per phase: state lives in files, not chat
- Fail-closed throughout
- a red gate stops the loop; nothing is weakened to pass
- state lives in files and ledgers, never in conversation memory
- Fail-closed: a red gate stops the loop; checks are never weakened to pass. Human gates stay human.

</details>

![Review gate: PR to main](diagrams/review-gate.svg)

*Figure: Review gate: from PR to main.*

<details>
<summary>Text description of this diagram</summary>

Every change lands as a PR; it merges only at a genuine 5/5 with all CI green on its own head

- PR opened · Policy gates · Providers · Review + fix · Verdict + CI
- caller template · pins · hardening · tier order · driver scores · auto-merge armed
- per repo · provider sync · exhaustion only · fix loop on head · only at 5/5 + CI
- Exceptions: a human or a fail-closed stop, never a quiet route-around
- Red gate → fix loop · Providers exhausted · Detections repo · Human gates
- a failing check stops the loop · all configured tiers used up · human-merge-only exception · deploys · deletes · licences
- checks are never weakened · exit 3 · nothing merges · never auto-merged · agents prepare, humans decide
- Source: org .github README and catalogue (platform laws). Gate detail: docs/architecture.md.

</details>

*As of 2026-12-08: the loop is the working method of every active programme
in this org (FSM programmes, the KB programme, this very page's programme).*

## The components

### Ultrathink — the planning layer

![Ultrathink](diagrams/component-ultrathink.svg)

*Figure: Ultrathink · the planning layer.*

<details>
<summary>Text description of this diagram</summary>

Rewrites a raw prompt into an XML-tagged spec and a Graph of Thought before any code exists

- INTERNALS
- Operator prompt · Uplift · XML spec + graph
- raw request, kept verbatim · prompt → XML spec · nodes → branches → · constraints, acceptance, nodes
- constraints · checks · critique → synthesis
- Client loop · Decisions
- Host agent · Issues and mirror
- host answers stages · recorded fallbacks
- answers each planning stage · issues, sub-issues, Notion
- server assembles · provider + reasons
- Tracking · ADLC FSM
- Operator decisions · Loop Contract
- Linear sub-issues · Loop Contract
- HITL answers, one at a time · reference semantics for FSMs
- mirrored in Notion · reference semantics
- Status (profile record)
- LIVE: 9 connector tools at parity with the Omp surface.
- Release-train anchor leg is dry-run only; first live submit awaits authorisation.
- Source: profile record as of 2026-12-08. Counts and status are the profile's own record, not re-verified here.

</details>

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

*Figure: Substrate · the memory fabric.*

<details>
<summary>Text description of this diagram</summary>

Shared memory and coordination: Postgres index, hash-chained ledger, memory graph, knowledge base

- INTERNALS
- Sessions and events · Work orders · Recall for next task
- agents write; HTIL bus reads · Postgres · sessions · event-driven queue · memory steers the next loop
- HTIL bus · first claim wins
- Project planning state · Queued work orders
- hash-chained log · derived memory
- .planning ingested as graph · to the session lane
- GreptimeDB backend · Hindsight
- Anchors
- Ledger writes · Anchor roots
- LightRAG corpora · Solana devnet
- from Ultrathink, Swarm, Realm · roots and counts only
- project-curated · roots + counts
- Status (profile record)
- LIVE: 89 MCP tools at operator parity, including the queue's five.
- Two-claimant queue proof passed on the production deployment.
- Source: profile record as of 2026-12-08. Counts and status are the profile's own record, not re-verified here.

</details>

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

*Figure: Swarm · graph engineering and subagents.*

<details>
<summary>Text description of this diagram</summary>

Decomposes work into tracked task graphs; signed assignments and gate verdicts, checked not asserted

- INTERNALS
- Brief · Workpool · Scheduler waves · Subagent steering
- a task to decompose · brief → subtask DAG · parallel waves · the host spawns; Swarm steers
- Swarm workpool layer
- Orchestrator · Signed verdicts
- Ed25519-signed · signed gate verdicts
- the only assigner (Ed25519) · gate proofs, checked
- proofs checked
- Python oracle · Rust via PyO3
- Gate evidence · Task-graph state
- effects in Python · crates via PyO3
- verdicts checked, not asserted · waves, assignments, gates
- Status (profile record)
- LIVE: 12 connector tools at parity, including signed assignments and gate verdicts.
- Workpool upgrade in flight: #120 (workpool layer) and #123 (caller sync) merged.
- Source: profile record as of 2026-12-08. Counts and status are the profile's own record, not re-verified here.

</details>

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

*Figure: Realm · persistent sandboxes.*

<details>
<summary>Text description of this diagram</summary>

Per-project sandboxes: runtimes and worktrees reconciled to finite states, with secure attach

- INTERNALS
- Sandbox requests · Event log · Persistent sandbox
- per project and per graph · reconciled states · per-graph JSONL · runtimes and worktrees per project
- source of truth
- Checkpoints
- Operator attach · Event log
- snapshot · restore · rcap2 UCAN + SIWS
- rcap2 UCAN + SIWS · source of truth for the graph
- Root guard · Anchor publish
- Checkpoint requests · Anchor publish
- fail-closed roots · admitted, not run
- snapshot and restore · deliberately not yet run
- Status (profile record)
- LIVE: 36 connector tools (MCP + ACP); blocked list empty.
- Anchor publish admitted but unexercised; the FSM programme has not started.
- Source: profile record as of 2026-12-08. Counts and status are the profile's own record, not re-verified here.

</details>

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

*Figure: Core (gsd-pstack): how the two plugins compose.*

<details>
<summary>Text description of this diagram</summary>

GSD-Core owns the outer loop; pstack runs inside each plan; /gsd-poteto and runner.py join them

- GSD-CORE · OUTER LOOP · PSTACK · EXECUTION
- Milestones & phases · poteto-mode
- one command for both plugins
- ROADMAP · STATE · phase dirs · executes inside each plan
- free text or <subcommand>
- discuss → plan → execute · smallest change · prove it
- subcommand or free text
- Gates · Workpool waves
- plan-checker · UAT · verify · wave units, one yield each
- runner.py · dispatch
- discuss is the question layer · Swarm workpool protocol
- exact first token wins
- else scored · HITL on near-tie
- Lifecycle record · Ralph loops
- .planning/ on disk · exec · milestone · debug
- dispatch
- GSD-Core owns this state · milestone: cap or stall → HITL
- tools.json · registry
- 71 tools, validated
- run state → .gsd/<tool>/runs
- .planning/ · GSD record · .gsd/<tool>/runs · Core · Done = evidenced pass
- STATE · ROADMAP · phase plans · recorded before work begins · verifying → done on a pass
- GSD lifecycle truth · selections.jsonl per dispatch · verdict from the verify leg
- Registry and suite counts: Core skill text as of 2026-12-15. Dispatch order is the runner contract.

</details>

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

*Figure: Provider hierarchy: exhaustion-only, fail-closed.*

<details>
<summary>Text description of this diagram</summary>

provider-select picks exactly one review provider before any review step runs: Muse > Qwen > OpenRouter

- exhausted · exhausted
- Review job starts · Tier 1 · Muse · Tier 2 · Qwen · Tier 3 · OpenRouter
- provider-select first · muse usage preflight · no preflight by design · HTTP 402 / 429 · quota text
- ok → select (available) · first real call is classified · ok → select (last tier)
- ok at any tier · exhausted
- Selection file · Retry once, then stop · Unknown output · All configured exhausted
- provider-selection.json · auth · subscription · outage · → malformed-output · exit 3 · no review runs
- written before review · malformed → exit 2 · never usage-exhausted · nothing merges
- Classification rules (classify.py)
- Spawn failures (E2BIG, ENOENT, EACCES, exit 126/127) → provider-outage, never usage-exhausted.
- HTTP 402 / 429 → usage-exhausted · 401 / 403 → auth-invalid · 500, 502–504 → provider-outage.
- An explicit HTTP status is checked before spawn text; exit-0 output is a provider response.
- Retryable classes get exactly one retry after backoff; they never advance the hierarchy.
- Source: actions/provider-select (select_provider.py, classify.py). Only usage-exhausted advances the hierarchy.

</details>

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
