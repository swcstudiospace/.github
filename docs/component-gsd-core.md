# GSD-Core — the outer loop

**Role.** GSD-Core owns the outer loop of every programme: milestones, the roadmap, phases and the `.planning/` state on disk. It decides what runs next and which gates a phase must pass. The agent does the work inside a phase; GSD-Core decides when that phase may move on.

![GSD-Core: the outer loop](../profile/diagrams/gsd-core-components.svg)

*Figure: GSD-Core: the outer loop.*

<details>
<summary>Text description of this diagram</summary>

new-milestone opens a milestone once; each phase runs discuss, plan, execute, verify; irreversible steps wait for an override

- PER PHASE · repeats for every phase in ROADMAP.md
- next phase
- from ROADMAP.md · adaptive questions · PLAN.md per phase · dependency-aware · conversational UAT
- one phase at a time · before planning · plan-checker gate · waves of plans · UAT gate
- CLOSE A MILESTONE · irreversible steps are gated
- cleanup · complete · Human gate · audit · ship
- archive phase dirs · archive the milestone · explicit override · vs original intent · PR and review
- of completed milestones · after the override · before complete · gap-closure phases · after verify passes
- STATE · GATES · TOOLS
- State on disk · Gates · Tools and agents
- STATE.md · ROADMAP.md · plan-checker before execute · gsd-core/bin/gsd-tools.cjs (node)
- phase dirs: CONTEXT · PLAN · SUMMARY · UAT before ship · workflows/ · agents/ · skills
- Source: Core skill list and gsd-poteto workflow (2026-12-15); profile record (2026-12-08) for the gates.

</details>

## Components

| Component | What it does | Where it lives |
| --- | --- | --- |
| Milestones and roadmap | A milestone is a set of phases with a goal. The roadmap lists the phases and tracks progress. | `ROADMAP.md` and `STATE.md` in `.planning/` |
| Phase artifacts | Each phase writes its context, plans and summaries (CONTEXT, PLAN, SUMMARY). | Phase directories under `.planning/` |
| Workflows | One per lifecycle step: new-milestone, discuss, plan, execute, verify, ship, autonomous, audit and complete. Loaded when the matching `/gsd-*` command runs. | `gsd-core/workflows/` |
| Agents | Sub-agents that a workflow spawns for a bounded job. | `agents/` |
| `gsd-tools.cjs` | The command-line surface the workflows call. Run with `node`. | `gsd-core/bin/gsd-tools.cjs` |
| Discuss | The only question layer. Gathers phase context through adaptive questions before planning. | `gsd-discuss-phase` |
| Plan-checker | A gate: a phase's plans must pass before execution. | Plan step |
| UAT | A gate: built features are validated by conversation before they ship. | `gsd-verify-work` |
| Cross-AI plan review | Optional with `--converge`: replans until the reviewers' concerns are resolved. | `gsd-plan-review-convergence` |
| Milestone close | Audit against the original intent, close gaps in a gap-closure phase, then archive. Completion is irreversible. | `gsd-audit-milestone`, `gsd-complete-milestone`, `gsd-cleanup` |

## Lifecycle

1. **Start.** `gsd-new-project` gathers context and writes PROJECT.md. `gsd-new-milestone` updates PROJECT.md and routes to requirements.
2. **Per phase.** discuss → plan → execute → verify. `gsd-execute-phase` runs plans in dependency-aware waves.
3. **Ship.** `gsd-ship` creates the PR, runs review, and prepares it for merge once verification passes.
4. **Close.** `gsd-audit-milestone` → `gsd-complete-milestone` → `gsd-cleanup`. Completion is irreversible, so it needs an explicit override.

`gsd-autonomous` runs discuss → plan → execute for every remaining phase, and `/gsd-poteto` drives it. Its flags:

- `--from N`, `--to N`, `--only N`: the phase range.
- `--interactive`: discuss asks its questions inline instead of auto-answering them.
- `--converge` (alias `--cross-ai`): planning runs through cross-AI review. Reviewer selectors: `--codex`, `--claude`, `--opencode`, `--ollama`, `--lm-studio`, `--llama-cpp`, `--all`, `--max-cycles N`.

## Rules

- Discuss is the only question layer. Plan-checker and UAT are the only gates (profile record, 2026-12-08).
- `.planning/` is GSD-Core's own lifecycle record. Edit it only inside a GSD workflow.
- Irreversible steps need an explicit override. The milestone close asks before it completes.
- Dispatched tools keep their run state in `.gsd/`, not in `.planning/` ([python layer](component-python-layer.md)).

## Status

Core skill list and gsd-poteto workflow text, as of 2026-12-15. The Core repository could not be read from the build sandbox, so these entries are not checked against Core's source. Workflow and agent locations come from the repo's GSD instructions.
