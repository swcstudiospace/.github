# Python layer — the subcommand dispatcher

**Role.** The python layer is what makes `/gsd-poteto` and the suite entries one dispatcher. It validates the tool registry, chooses a tool for a request, records the run before work begins, and reports run state.

![runner.py dispatch flow](../profile/diagrams/dispatch-flow.svg)

## Scripts

| Script | What it does | Notes |
| --- | --- | --- |
| `omp-plugin/scripts/runner.py` | Dispatch, run recording, `status` and `resume` | The enforcement core. |
| `omp-plugin/registry/tools.json` | The registry of 71 tools: names, declared cues, entry contracts | Source for dispatch. |
| `omp-plugin/scripts/tool_registry.py` | Validates the registry | |
| `omp-plugin/scripts/catalog_lint.py` | Guards the catalogue against the registry | |
| `scripts/suite_route.py` | Confirms suite selection | Workers may call it before dispatch. |
| `omp-plugin/scripts/memory_bridge.py` | Builds one deterministic brief from merged recall and reflect, MemPalace and `.planning/`, deduped by stable key and content identity | Workers run it before `resume-pickup` and `learn-close`. |
| `omp-plugin/scripts/ralph_milestone.py` | State machine for milestone runs: frozen plan hash, finite iteration cap, stall detection | Cap or stall goes to HITL. |

## Dispatch rules

1. An exact registry name as the first token selects that tool. The token has one leading `/` dropped, is lowercased, and has trailing `:;,` stripped repeatedly. Only position zero counts. `--tool` beats the first token.
2. An unknown first token is not an error. Selection then runs over the full original prompt.
3. Scoring uses the suite router's patterns plus each tool's declared cues. Below the confidence threshold, selection falls back to `workbook-select`.
4. Two materially different tools inside the ambiguity margin park the run for HITL. The runner does not guess.
5. Every dispatch is recorded under `.gsd/<tool>/runs/` before work begins. The rationale is appended to `.gsd/_dispatch/selections.jsonl`.
6. A run reaches `done` only through `verifying`, on an evidenced pass from the tool's declared verification leg.

## Run state

- `python3 omp-plugin/scripts/runner.py status --run <id>` reports the recorded state.
- `python3 omp-plugin/scripts/runner.py resume --run <id>` reports the recorded state and what is still owed. It never invents progress.
- `.gsd/` is Core's run state. `.planning/` stays GSD-Core's lifecycle record ([GSD-Core](component-gsd-core.md)).

## Status

Core skill text (gsd-poteto subcommand dispatch and core tool wiring), as of 2026-12-15. The scripts are in the Core repository, which the build sandbox could not read. The `setup-core` composite checks out a pinned Core and proves its entry points run ([actions/README.md](../actions/README.md)). That check has not run yet.
