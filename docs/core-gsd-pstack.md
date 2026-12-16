# Core (gsd-pstack)

**Upgrade.** The toolkit used to run two separate plugins: **GSD-Core** (the outer
loop) and **pstack** (execution inside each plan, a Cursor plugin). They are now
one pair named **Core (gsd-pstack)**. **`/gsd-poteto`** and a set of python
subcommands run both through one dispatcher, so a single entry point drives the
whole loop.

![How the two plugins compose](../profile/diagrams/core-gsd-pstack.svg)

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

## Parts

| Part | Role | What it owns or does |
| --- | --- | --- |
| **GSD-Core** | Outer loop | Milestones, roadmap and phases; `.planning/` state on disk; workflows in `gsd-core/workflows/`; agents in `agents/`; CLI `gsd-core/bin/gsd-tools.cjs` (run with `node`). Discuss is the only question layer; plan-checker and UAT are the only gates. |
| **pstack** | Execution | poteto-mode inside each plan. Its working principles: smallest change that meets the goal; deletion before addition; name the data shape first; prove it against the real artifact. |
| **Workpool waves** (pstack, Swarm protocol) | Fan-out | One pool per phase step; wave units completed in order, one yield per unit; disjoint blast radii run as parallel lanes; bulk goes to workers and only summaries return to the main thread. |
| **Ralph loops** (pstack) | Unattended runs | `ralph-exec` (a failing work unit to completion), `ralph-milestone` (a milestone as the goal), `ralph-debug` (root-cause debugging with persistent state). `ralph-milestone` has a finite iteration cap and stall detection: cap or stall → HITL, never unbounded retry. |
| **`/gsd-poteto`** | Entry point | One command for both plugins. Free text or `<subcommand>`. Flags pass through: `--from`, `--to`, `--only`, `--interactive`, `--converge` / `--cross-ai`, and reviewer selectors. |
| **`runner.py`** | Dispatcher | Explicit first token wins; otherwise scores the prompt against registry cues; parks for HITL on a near-tie; never guesses. |
| **`tools.json`** | Registry | 71 registered tools (Core skill text, 2026-12-15). Validated by `tool_registry.py`; guarded by `catalog_lint.py`. |

## Component pages

Each part has a page with text and a diagram: [GSD-Core](component-gsd-core.md) ·
[pstack](component-pstack.md) · [python layer](component-python-layer.md).

## Python subcommand layer

| Script | Purpose |
| --- | --- |
| `omp-plugin/scripts/runner.py` | Dispatch and run state. `status --run <id>`, `resume --run <id>`. |
| `omp-plugin/scripts/tool_registry.py` | Validates `registry/tools.json`. |
| `omp-plugin/scripts/catalog_lint.py` | Guards the registry and catalogue. |
| `scripts/suite_route.py` | Confirms suite selection before dispatch. |
| `omp-plugin/scripts/memory_bridge.py` | Builds one deterministic brief: merged recall and reflect, MemPalace, and `.planning/`, deduped by stable key and content identity. |
| `omp-plugin/scripts/ralph_milestone.py` | State machine for milestone runs: frozen plan hash, finite iteration cap, stall detection. Cap or stall → HITL. |

These paths are inside the Core repository, not this one. This repo consumes Core
through `actions/setup-core`, which checks it out at a pinned SHA and proves the
entry points run.

## Dispatch contract

1. Every dispatch is recorded **before** work begins under `.gsd/<tool>/runs/`.
2. The selection rationale is appended to `.gsd/_dispatch/selections.jsonl`.
3. A run reaches `done` only through the `verifying` state, on an evidenced pass verdict from the tool's declared verification leg.
4. `resume` reports the recorded state and what is still owed. It never invents progress.

`.planning/` remains GSD-Core's own lifecycle record. `.gsd/` is the Core-owned run state.

## Using it

```text
/gsd-poteto                      # autonomous run of remaining phases
/gsd-poteto <subcommand> <text>  # name a registered tool explicitly
```

```sh
python3 omp-plugin/scripts/runner.py status --run <id>
python3 omp-plugin/scripts/runner.py resume --run <id>
```

## Status

Core skill text, as of 2026-12-15. The runner, registry and python layer are
described from the Core skill; this repository does not vendor or execute them.
The `setup-core` composite is written but has not run on a host yet; its first
run is part of the ship packet.
