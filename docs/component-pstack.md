# pstack — execution inside each plan

**Role.** pstack runs inside each plan. It sets how a change is made (poteto-mode), how work fans out (workbooks, workpool waves, `poteto-autonomous`), when an unattended run must stop (HITL-only pauses, ralph loops), and how a result is proven.

![pstack components](../profile/diagrams/pstack-components.svg)

*Figure: pstack: execution inside each plan.*

<details>
<summary>Text description of this diagram</summary>

poteto-mode principles judge each change; workbooks, workpool waves and ralph loops run it; HITL-only pauses guard it

- PRINCIPLES · how every change is judged
- smallest change · delete before add · name the data shape · prove it works
- least diff that meets the · remove dead code first, · shape the data first, · against the real artifact,
- goal; no drive-by edits · then add the minimum · then write the code · never a proxy or a compile
- EXECUTION · fan-out and loops
- workbook selection · poteto-autonomous
- GSD workbooks for phases; · one pool per phase step; · one playbook per phase type; · exec · milestone · debug;
- matching workbook otherwise · one yield per wave unit · one background Task per unit · milestone: cap or stall → HITL
- GUARDS · what stops a run
- retry once, then HITL · fresh worker per retry
- deploys · deleted data · force-push · verify fails: one bounded retry · follow-ups get a fresh worker
- outside messages · failing head · with the evidence attached; · with the original brief and the
- user-visible bug · validation request · then HITL, both verdicts in STATE · prior report; never resume one
- Source: Core skill text, gsd-poteto Poteto-inner section (2026-12-15). Suite table: 32 named entries plus the workbook fallback.

</details>

## Principles (poteto-mode)

| Principle | What it changes |
| --- | --- |
| Smallest change that meets the goal | The diff stays on the cause. No drive-by edits to neighbouring code. |
| Deletion before addition | Dead code and redundant layers go first. Something is added only when the goal needs it. |
| Name the data shape first | Types, schemas and state fields are fixed before the code that uses them. |
| Prove it against the real artifact | Verification runs the real thing. A proxy or "it compiles" is not proof. |

## Execution components

- **Workbook selection.** Phase discuss uses `gsd-discuss-phase`. Phase planning uses `gsd-plan-phase`, or `gsd-plan-review-convergence` when `--converge` is set. Phase build uses the `gsd-execute-phase` wave plan. Large, cross-cutting or unattended work with no matching workbook is decomposed into a task DAG and dispatched. Investigation, bug fix, performance issue, refactor and prototype each route to their matching workbook.
- **Workpool waves (Swarm protocol).** One pool per phase step. Wave units are numbered and complete in order, with one yield per unit. Disjoint blast radii run as parallel lanes. Bulk work goes to workers; only summaries return to the main thread.
- **`poteto-autonomous`.** The pstack-native equivalent of `gsd-autonomous`. It picks a poteto-mode playbook per phase type and spawns one background Task subagent per wave unit. GSD keeps ownership of the todo list, `.planning/` and verification.
- **Ralph loops.** Three unattended entries. `ralph-exec` runs a failing phase work unit to completion. `ralph-milestone` runs a milestone as the goal. `ralph-debug` does root-cause debugging with persistent state. `ralph-milestone` is the one with a state machine (`ralph_milestone.py`): a frozen plan hash, a finite iteration cap and stall detection. Cap or stall goes to HITL. It never retries without bound.

## Verification and pauses

- **Prove it works.** Workers yield evidence: what ran, against what, and the result. The orchestrator verifies once, at join.
- **Retry once, then HITL.** A failed verification gets one bounded retry with the failure evidence attached. If that fails too, the grey area goes to a human, and both verdicts are recorded in STATE.
- **Fresh worker per retry.** A fix round, follow-up, retry or next queue item goes to a fresh worker. The brief is the original one, plus every later directive and the prior worker's report. A worker is not resumed for state that can be copied.
- **HITL-only pauses.** A run stops only for: deploys; deleted data; force-push to a shared branch; a message to someone outside the run; a failing run at this head; a bug a user would hit; or an explicit validation request. Reversible work proceeds, and the result is presented afterwards.
- **Session overrides.** "Don't stop", "run until done" and similar instructions mean keep going.

## Suite routing

Workers match a task to a suite entry by its shape, so no user-facing subcommand is needed. `suite_route.py` confirms the choice before dispatch. Free-text use is unchanged.

| Task shape | Suite entry |
| --- | --- |
| Failing phase work unit, unattended run to completion | ralph-exec |
| Milestone-as-goal run to completion | ralph-milestone |
| Root-cause debugging with persistent state | ralph-debug |
| PR checks red inside ship flow | ci-ship |
| Watching CI or PR status to green, watch-only (no landing/merging) | watch-pr |
| Review findings to fix | review-fix |
| Gather phase context through adaptive questioning before planning | discuss-forge |
| Phase needs a detailed, verifiable plan before build | plan-forge |
| Ambiguous or untestable spec needing sharpened acceptance criteria | spec-sharpen |
| Phase build as an ordered execution wave | execute-wave |
| Built work needing end-to-end verification / UAT against the real artifact | verify-uat |
| Milestone or phase needing an audit sweep for gaps and unverified items | audit-sweep |
| Security review gate before ship | secure-gate |
| Docs needing verification against implemented behavior | docs-verify |
| UI work needing a design contract before frontend build | ui-contract |
| Throwaway spike or prototype to settle a fork in the road | spike-prototype |
| Small bounded task best fanned out to parallel workers | quick-fanout |
| Phase or milestone closeout capturing learnings | learn-close |
| Resuming interrupted work / session pickup | resume-pickup |
| Retroactive UI audit | ui-review-loop |
| Deep maintainability review of phase diff | code-review-deep |
| Roll back a phase safely | phase-undo |
| Audit AI phase eval coverage | eval-audit |
| Latency or throughput regression to fix from a measurement | perf-issue |
| Behavior-preserving restructure or cleanup (no behavior change) | refactor |
| Open question about how the system behaves | investigate |
| Screen or output must match a reference rendering pixel-exact | visual-parity |
| Post-hoc log, trace, or dump analysis from an existing artifact | trace-forensics |
| Live-process or production diagnosis from a captured signal | runtime-forensics |
| Designing or running a scored evaluation | design-eval |
| Drafting or modifying a reusable skill | author-skill |
| Lifecycle status, run, resume, audit, or help operation | lifecycle (gsd-progress / gsd-stats / gsd-autonomous / gsd-resume-work / gsd-audit-milestone / gsd-help) |
| Anything else | workbook selection (fallback) |

## Status

Core skill text (gsd-poteto and poteto-autonomous), as of 2026-12-15. Not checked against the Core repository. The skill names 32 suite entries plus a fallback ("32+1").
