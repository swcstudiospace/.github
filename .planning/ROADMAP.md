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
