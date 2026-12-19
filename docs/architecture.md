# Architecture: agents, layers, models, users

The USSR Toolkit is **bot-agnostic**. Muse is the default hub today, not the only
one. Any agent or bot that speaks the Core surfaces (skills, `/gsd-poteto`, the
python subcommands, MCP or CLI tools) can drive the same layers, and the model
tier is an ordered list, not a fixed pair.

Read the diagram top-down in design order: **Agent/Bot → Layer → Models → User**.

![Agents, layers, models, users](../profile/diagrams/architecture.svg)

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
| 2 · Claude (Anthropic API) | `claude-haiku-5-5` | HTTP 429 and quota wording; first real invocation is classified | No reliable preflight; tentative without a probe |
| 3 · DeepSeek (DeepSeek API) | `deepseek-v4-flash-vision-exp` | HTTP 402 / 429 and quota wording; first real invocation is classified | No reliable preflight; tentative without a probe |
| 4 · Qwen | `qwen4-max` | First real invocation is classified | No reliable preflight by design |
| 5 · OpenRouter (via Omp) | `meta/muse-ember-1.1:free` | HTTP 402 / 429 and quota wording | Tentatively available without a probe |

The order is the `provider_order` input (default
`muse,claude,deepseek,qwen,openrouter`). It can reorder or trim the tiers, but
any non-default order — non-muse-first, or a muse-first trim/reorder such as
`muse,openrouter` — requires a repo admin, like `force_provider`. Adding a
provider needs a probe, a classifier pattern set and a `DEFAULT_MODELS` entry in
`select_provider.py`; the input alone does not add one. Detail:
[provider-hierarchy.svg](../profile/diagrams/provider-hierarchy.svg) and
`actions/provider-select/README.md`.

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

## The review gate

![Review gate](../profile/diagrams/review-gate.svg)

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

## Coverage

Per-component coverage, with the gaps named, is in the [coverage checklist](coverage-checklist.md).
