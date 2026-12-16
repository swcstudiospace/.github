# HITL log: questions, defaults, and what is pending

BLOCKING items pause only the work they affect. Defaults applied are reversible. Every item below is recorded as pending until a human answers.

| ID | Kind | Question | Default applied | Status |
| --- | --- | --- | --- | --- |
| Q1 | BLOCKING | Which repositories and milestones are in scope? | this repository only; milestones from .planning/ROADMAP.md, reconciled with Linear | PENDING confirmation |
| Q2 | BLOCKING | May Action upgrades include breaking interface changes? | no, except the security fix in Q5 | PENDING confirmation |
| Q3 | non-blocking | How are Cursor plugins (pstack) and out-of-repo components documented? | document what is in this repo; summarise and link the rest | applied |
| Q4 | non-blocking | How is 5/5 recorded and who merges? | evidence-linked checklist in the PR body; merge through ship at 5/5 with CI green | applied; PR #50 merged by owner exception, see Q6 |
| Q5 | BLOCKING, per change | provider-select: `actor` and `actor_permission` are now ignored and the gate checks github.actor via gh api (fail closed) | keep the security fix; migration note in docs/provider-select-migration.md; no tag cut | PENDING owner approval |
| Q6 | record | PR #50 merged with gh pr merge outside ultrathink-ship, under the owner's HITL answer "Merge on receipts (owner exception, as #42/#48)". Reviewer 3/5, driver 0/5 at merge. No branch protection existed to bypass. | disclosed on PR #50 before merge | recorded |
| Q7 | escalation | PR #51: the Muse fix loop pushed 16 "address review findings (round 1)" commits (9 after my merge 17ed859), touched a generated artifact in 14 of them, and produced no verdict. Each push cancelled the previous run. | cancelled run 49806909125; removed the artifact; no further pushes | PENDING decision: see the disposition question |
| O1 | open gate | Three-bot activation: budget ceiling, opt-outs, terms (docs/three-bot-activation.md section 0). Blocks the REVIEWER_REF bump. | none | PENDING owner |
| O2 | open gate | Required check `Red Team`. Main has no branch protection to attach it to. | none | PENDING owner: create protection first, then add the check |
| O5 | open gate | Open PR collision check | done in Expansion run; PR #46 overlap noted | closed |

## Decisions added after the judge review (2026-12-16)

| ID | Kind | Question | Recommended default | Status |
| --- | --- | --- | --- | --- |
| Q8 | BLOCKING for CI behaviour | Add concurrency groups to the 37 workflows that have none? It changes CI: cancel-in-progress would cancel runs that now finish. | add to pull_request workflows only, cancel-in-progress true; leave detection, release and deploy workflows as they are | PENDING owner |
| Q9 | policy | Dedupe the provider-select copies (point the in-repo callers at actions/provider-select, drop the sync check)? | defer to the later dedupe wave; the sync check keeps the copies identical until then | PENDING owner |
| Q10 | policy | Run zizmor and gitleaks in CI with pinned binaries? Neither is installed here, so the gate is NOT RUN. | add both in a follow-up PR with pinned versions and a required-check-free job first | PENDING owner |
