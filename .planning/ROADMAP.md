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

## Progress (reconciled 2026-12-19 to merged truth)

Everything below is on `main` unless stated. Evidence: `git log origin/main`, `gh pr list --state all`, STATE.md.

### Milestone 1: Code Actions Expansion (phases 1-6)

| Phase | Status |
| --- | --- |
| 1. Three-bot review contract | Merged (PR #50). Hierarchy driver landed (PRs #54, #55: five-provider chain, `REVIEWER_REF` bump b443c3c). Activation record `docs/three-bot-activation.md` §0 still blank: **O1 deferred by owner 2026-12-19** |
| 2. Full .github suite gaps | Merged (PR #50) |
| 3. Detection-as-Code harness+ | Merged (PR #50). Detections repo: seed #1, packs #5, callers #2 merged 2026-12-19 (owner HITL) |
| 4. Red Team CI/CD pack | Merged (PR #50); enforcing since the U4 flip; `Red Team` is a required check on `main` (O2, applied 2026-12-19) |
| 5. Enterprise quality gate | Merged (PR #50); extended by PR #56 (actionlint gate, detection-pipeline and pin-guard tests, zizmor high 13 to 0) |
| 6. Verification + ship packet | Merged (PR #50) |

### Milestone 2: Toolkit and platform hardening (graph ut-09cb510bc3-290c2ec2, SPE-50942..50949)

| Phase | Status |
| --- | --- |
| 1. Discovery and ground truth | Done (baseline/) |
| 2. Inventory | Done (baseline/inventory.csv) |
| 3. Tracker mapping | Done; Linear and Notion reconciled 2026-12-19 (TRACKER-MAP.md) |
| 4. Actions upgrade | Done at the decided scope (PRs #51, #53, #55) |
| 5. Diagrams and docs | Done at toolkit scope, H-C (PR #51) |
| 6. Critique and HITL batch | Done; answers in HITL-LOG.md through 2026-12-19 |
| 7. Verification gates | Done (PR #52 scans in CI, PR #56 quality pass) |
| 8. Integration, milestone audit, complete, cleanup | **Audit written** (MILESTONE-AUDIT.md, `gaps_found`). Complete and cleanup HELD: irreversible, and O1, O3, O4 and the Wave 6 GitHub App click are open |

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

## Run 8 update (2026-12-20, Code Actions forensic follow-through)

### Phase 9: Detection-as-Code production loop and forensic upgrades
**Goal:** the DaC loop evaluates real events once, is watched, and its governance is platform-true; findings of the 2026-12-20 forensic (U1 to U11) each have a disposition.
**Status:** partial. Linear graph `ut-7310601d28-9807b5f6`: 11 node issues SPE-52575 to 52585 under SPE-47662, 27 sub-issues, mirrored in Notion (see TRACKER-MAP.md).

| Item | Status |
| --- | --- |
| U1 re-review of exception heads (O6) | blocked: Muse quota until 2026-12-21; fallback legs unreliable (see MILESTONE-AUDIT G11) |
| U2 re-pin `/opt/org-github` | done 2026-12-20 (4caefd7); pack_hash unchanged. Second re-pin after #65 is owner-gated |
| U3 detections governance | done: CODEOWNERS (detections #10), main protected, read back. `pack-validate` becomes requirable with detections #11 |
| U4 tracker close-out, Wave 7 | Wave 7 actionlint finding disposed (stale 1.7.7 binary; pinned 1.7.12 gate green). SPE-47677/47678 and SPE-47689 closure pending (rows in this graph) |
| U5 Sandchest activation runbook | built (`docs/runbooks/sandchest-activation.md`); the App click is still the owner's |
| U6 dead-man checks | built, not installed |
| U7 real events, once-only verdicts, packs evaluated | built and proven on real artifacts; install on the VPS is owner-gated |
| U8 promotion standard | proposal (`docs/dac/promotion-standard.md`); owner decision |
| U9 estate-signal packs | two shadow packs (detections #11) |
| U10, U11 | designs (`docs/designs/`) |


## Phase 9 addendum 2026-12-21 (Run 9)

Merged: .github #67 (b5641c8) and detections #12 (6188ecb), Muse skipped by owner instruction (HITL R9-1); independent agent reviews are the record. U1 remains blocked (no recorded 5/5; G10). U6/U7 code is merged and proven on scratch artifacts; VPS installs are owner-gated (G14), so production still evaluates the frozen sample inbox. U8 is built (soak publisher + promote-check consumption); no binding is promoted until real soak evidence exists. U9 expanded: 6 Sigma rules and 11 packs, 21 packs bound shadow. G13 closed (pack_hash covers packs, R9-2). SPE-47677/47678 closed on Z2. Notion mirror blocked: workspace payment failed (`restricted_resource`).
