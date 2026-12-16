# Architecture: agents, layers, models, users

The USSR Toolkit is **bot-agnostic**. Muse is the default hub today, not the only
one. Any agent or bot that speaks the Core surfaces (skills, `/gsd-poteto`, the
python subcommands, MCP or CLI tools) can drive the same layers, and the model
tier is an ordered list, not a fixed pair.

Read the diagram top-down in design order: **Agent/Bot → Layer → Models → User**.

![Agents, layers, models, users](../profile/diagrams/architecture.svg)

## 1 · Agent / Bot — what asks for work

| Actor | Role today | How it attaches |
| --- | --- | --- |
| Muse | Default hub (Omp replacement); VPS sessions; Actions bot `muse-code-review[bot]` | Toolkit connector and MCP surfaces; review gate via `workflow-templates/muse-review.yml` |
| Omp | Harness with Task subagents; installed in Actions by `actions/install-omp-cli` | CLI; OpenRouter route in the review hierarchy |
| Actions bots | Review, triage, fix loops, scheduled reports; `runs-on: [self-hosted, vps]` | Caller templates in `workflow-templates/` → reusable workflows → composites in `actions/` |
| Other agents | Cursor, Claude Code and Grok hosts load the Core skills; pstack ships as a Cursor plugin | MCP or CLI; no change to the layers below |

Any new agent or bot needs no layer change. It needs an entry point (a skill, an
MCP server, or a CLI call into `runner.py`) and an identity that the gates can
attribute work to.

## 2 · Layer — Core and the Toolkit services

**Core (gsd-pstack)** is GSD-Core and pstack, now one plugin pair with one entry
point. See [core-gsd-pstack.md](core-gsd-pstack.md).

| Part | Owns | Page |
| --- | --- | --- |
| GSD-Core | The outer loop: milestones, roadmap, phases, `.planning/` state | [component-gsd-core.md](component-gsd-core.md) |
| pstack | Execution inside each plan: poteto-mode, Swarm-protocol fan-out, ralph loops | [component-pstack.md](component-pstack.md) |
| `/gsd-poteto` + python subcommands | One command for both plugins; `runner.py` dispatches to a registered tool | [component-python-layer.md](component-python-layer.md) |
| Ultrathink | Planning layer: prompt → XML spec + Graph of Thought; tracking gateway | [component-ultrathink.md](component-ultrathink.md) |
| Substrate | Memory fabric: coordination index, work-order queue, ledger, memory graph, KB | [component-substrate.md](component-substrate.md) |
| Swarm | Task graphs, waves, signed assignments and gate verdicts | [component-swarm.md](component-swarm.md) |
| Realm | Persistent sandboxes: runtimes, worktrees, checkpoints, secure attach | [component-realm.md](component-realm.md) |
| Review gate | Org Actions that merge only at a genuine 5/5 with green CI | [review gate](#the-review-gate) |

## 3 · Models — exposed through `provider-select`

Models sit behind one composite action, `actions/provider-select`. It selects
**exactly one** provider per job before any review step runs, and only
`usage-exhausted` advances the hierarchy. Every other failure is retried once and
then fails loudly. Nothing downgrades silently.

| Tier (default order) | Default model | Exhaustion signal | Limit |
| --- | --- | --- | --- |
| 1 · Muse | `muse-ember-1.1` | `muse usage` preflight | Pattern-based; unknown wording is never exhaustion |
| 2 · Qwen | `qwen4-max` | First real invocation is classified | No reliable preflight by design |
| 3 · OpenRouter (via Omp) | `meta/muse-ember-1.1:free` | HTTP 402 / 429 and quota wording | Tentatively available without a probe |

The order is the `provider_order` input (default `muse,qwen,openrouter`). It can
reorder or trim the tiers, but any non-default order — non-muse-first, or a
muse-first trim/reorder such as `muse,openrouter` — requires a repo admin,
like `force_provider`. Adding a fourth provider needs a probe, a classifier
pattern set and a model entry in `select_provider.py`; the input alone does not
add one. Detail: [provider-hierarchy.svg](../profile/diagrams/provider-hierarchy.svg)
and `actions/provider-select/README.md`.

## 4 · User — the operator and the human gates

The operator sets intent, answers HITL questions, and holds the gates that are
never automated: the merge of record for anything outside the 5/5 gate, deploys,
data deletion, licences, live money, and Detection-as-Code PRs (human-merge-only).
Agents prepare; humans decide. Every HITL decision flows back up through the layers
and is recorded in `.planning/` or the tracker of record.

## One task, end to end

1. The operator's brief is kept verbatim and uplifted by **Ultrathink** into a spec and a graph.
2. **GSD-Core** turns the graph into phases and plans in `.planning/`; `/gsd-poteto` dispatches each step through `runner.py`.
3. **pstack** executes each plan in poteto-mode; wide work fans out through **Swarm** waves.
4. Work runs in a **Realm** sandbox; checkpoints are taken there.
5. The change goes out as a PR and passes the **review gate**: policy gates, provider selection, review and fix loop, a genuine 5/5, all CI green.
6. **Substrate** records the ledger entry and memory, which steers the next loop.

![The GSPL loop](../profile/diagrams/gspl-loop.svg)

## The review gate

![Review gate](../profile/diagrams/review-gate.svg)

A PR merges only when the review scores a genuine 5/5 **and** the PR's own CI is
green on its head. A red gate stops the loop; it is never weakened. Exceptions
are human or fail-closed by design.

## Invariants every layer keeps

- **Receipts, not claims.** A completion claim cites a command and its exit code.
- **Fail-closed.** Unconfigured or unverifiable state is refused with the reason named.
- **Mutations land as PRs.** Nothing writes to a protected branch directly.
- **Human gates stay human.**
- **Built ≠ wired ≠ live.** Status uses those three words, distinctly.

## Status and as-of

Counts and versions come from the profile record (2026-12-08) and the Core skill
text (2026-12-15). They were not re-verified against live services for this page.
Component pages say where each claim comes from.
