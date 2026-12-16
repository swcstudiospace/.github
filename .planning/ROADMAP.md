# Roadmap: Code Actions Expansion — 3-Bot Review, Detection-as-Code, Red Team CI/CD

Milestone goal: the org `.github` suite is complete and self-testing —
three-bot review under one reconciled contract, Detection-as-Code
with an evasion loop, and a Red Team pack that continuously attacks
the CI/CD gates and proves they hold. Everything lands on `main` via
PR through the 5/5 + all-green-CI gate. No exception.

Programme home: Linear **P-SPE-15** (extended). Prior waves 3–4 of
Ultrathink session 1cac07fa already merged (PRs #42, #48); this
milestone programmes the outstanding work as GSD-Core phases.
Phase plans: `.gsd/expansion-phase-0N-PLAN.md` (normalised to
`.planning/phases/` by handoff step 1).

## Phases

| # | Phase | Goal | Lands in |
| --- | --- | --- | --- |
| 1 | Three-bot review contract | Split-trigger policy (H2) as the single contract; activation runbook for the `REVIEWER_REF` bump that makes the hierarchy live | this repo (docs) + ultrathink (driver, via runbook) |
| 2 | Full .github suite gaps | Org health files completed (conduct, support, discussion templates); new caller templates offered org-wide | this repo |
| 3 | Detection-as-Code harness+ | Pack schema (general + Web3) named; caller template for the pipeline reusable; evasion-fixture loop wired to Phase 4 | this repo + spec for `detections` |
| 4 | Red Team CI/CD pack | 8 adversarial cases / 5 attack classes (H4), zero-dep runner, L1 workflow + caller template (H3) | this repo |
| 5 | Enterprise quality gate | `validate.yml` runs Red Team L1 beside existing guards; catalogue + README updated honestly (proof levels) | this repo |
| 6 | Verification + ship packet | Node verification over real artifacts; PR/branch/commit packet; Linear+Notion sync payloads; L2 flip criteria recorded | this repo |

## Progress

| Phase | Status |
| --- | --- |
| 1. Three-bot review contract | Built locally 2026-12-14 — static-proven; activation pending ultrathink `REVIEWER_REF` bump (cross-repo) |
| 2. Full .github suite gaps | Built locally 2026-12-14 — static-proven; discussion-template files specced (host mkdir, sandbox cannot create dirs) |
| 3. Detection-as-Code harness+ | Built locally 2026-12-14 — static-proven; pack execution phases specced for `detections` |
| 4. Red Team CI/CD pack | Built locally 2026-12-14 — runner-proven (node); L1 until flip criteria met |
| 5. Enterprise quality gate | Built locally 2026-12-14 — static-proven (python guards run in GitHub CI, not the build sandbox) |
| 6. Verification + ship packet | Built locally 2026-12-14 — handoff packet `.planning/HANDOFF.md`; PR + tracker creation execute host-side per H1 |

## Out of scope (deliberate)

- Live attacks against real org repos, runners, or secrets (H3).
- Sandchest install/model sourcing (q2 — separate named step).
- Detection rule packs themselves (q1/H5 — `detections` repo phases).
- Settings-baseline adoption (owner decision §14.5 still open; drift
  action stays report-only). FUNDING.yml (no verified funding handles).

## Run 4 update (2026-12-16)

This update supersedes the Progress table above.

| Phase | Status |
| --- | --- |
| 1 to 6 (Expansion) | merged to main at b9df53d (PR #50); U4 flip done; required-check step blocked (main has no protection) |
| 7 to 10 (Toolkit) | on PR #51, open; review loop escalated (HITL-LOG Q7) |
| Current milestone (gsd-poteto request) | Wave 0 artifacts written; no GSD phases created yet; discuss, plan and execute not yet run per phase |

## Milestone: gsd-poteto request (2026-12-16)

Phases for the remaining work. Status is the state on PR #51 head afc63c4, not a plan for future work.

### Phase 1: Discovery and ground truth
**Goal:** repo facts, gate baseline and the blocking questions, recorded before any change.
**Status:** partial. Baseline in .planning/baseline/gates.md; required checks read (no protection on main).

### Phase 2: Inventory of actions, workflows, detections and plugins
**Goal:** counts from commands, re-runnable.
**Status:** partial. Counts in .planning/INVENTORY.md; no per-file CSV yet.

### Phase 3: Tracker mapping
**Goal:** one ledger from milestones to GSD phases, Linear, Notion and PRs.
**Status:** partial. .planning/TRACKER-MAP.md written; sub-issue closures and toolkit rows queued in SYNC-QUEUE.md.

### Phase 4: Actions upgrade
**Goal:** upgrade the org actions without breaking callers.
**Status:** partial. provider_order and setup-core on PR #51; actor inputs changed (approved, Q5). Concurrency added to the three PR-triggered workflows (owner decision Q8); the review gate is excluded. Per-action tests for the other composites are not done.

### Phase 5: Diagrams and docs
**Goal:** Agent/Bot, Layer, Models, User diagrams; per-component text and diagram.
**Status:** mostly built on PR #51: 12 SVGs reviewed, captions and text descriptions added. Composites and workflows have no diagrams (docs/coverage-checklist.md).

### Phase 6: Critique and HITL batch
**Goal:** every blocking question answered by a person.
**Status:** partial. Batch recorded in .planning/HITL-LOG.md; answered 2026-12-16 (Q1, Q2, Q5, Q7, Q8).

### Phase 7: Verification gates
**Goal:** the gate list, each result recorded as PASS, FAIL or NOT RUN.
**Status:** partial. zizmor and gitleaks NOT RUN (not installed); all others recorded.

### Phase 8: Integration, milestone audit, complete and cleanup
**Goal:** STATE and ROADMAP reflect true progress; audit, complete and cleanup done.
**Status:** not started. Blocked by Phases 4 to 7 open items and by HITL answers.

## Run 5 update (2026-12-16, poteto pass 5)

This update supersedes the Run 4 table for the phases listed.

| Phase | Status |
| --- | --- |
| 1. Discovery and ground truth | done: baseline recorded; required checks read with admin evidence (`baseline/required-checks.md`) |
| 2. Inventory | done: per-file CSV `baseline/inventory.csv` (54 rows) from `baseline/inventory_csv.py`; INVENTORY counts corrected |
| 3. Tracker mapping | done: n1 closures and toolkit supersession recorded; host-only sync items in SYNC-QUEUE |
| 4. Actions upgrade | done at the decided scope: provider-select, setup-core, concurrency on the PR workflows and on the four PR-triggered templates (H-B). Per-action tests for the seven untouched composites are out of scope (H-C) |
| 5. Diagrams and docs | done at the toolkit scope (H-C): 12 SVGs, 9 pages, catalogue rows, runbook risks and front door verified (V1 to V4). Composite and workflow diagrams are out of scope (H-C) |
| 6. Critique and HITL batch | done: owner answers H-A to H-E recorded in `HITL-LOG.md`; H-A and H-B applied on this branch |
| 7. Verification gates | done for evidence: zizmor and gitleaks run (`baseline/scans.md`). Q10 decided (H-D): report-only follow-up PR, prepared locally, opened after PR #51 merges |
| 8. Integration, milestone audit, complete, cleanup | not started: blocked by the hold on PR #51, the owner items O1, O2 and Q9, and the exhausted OpenRouter credit. The complete step is irreversible |
