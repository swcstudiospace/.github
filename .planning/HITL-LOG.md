# HITL log: questions, defaults, and what is pending

BLOCKING items pause only the work they affect. Defaults applied are reversible. Every item below is recorded as pending until a human answers.

| ID | Kind | Question | Default applied | Status |
| --- | --- | --- | --- | --- |
| Q1 | BLOCKING | Which repositories and milestones are in scope? | this repository only; milestones from .planning/ROADMAP.md, reconciled with Linear | CONFIRMED 2026-12-16 (owner) |
| Q2 | BLOCKING | May Action upgrades include breaking interface changes? | no, except the security fix in Q5 | CONFIRMED 2026-12-16 (owner) |
| Q3 | non-blocking | How are Cursor plugins (pstack) and out-of-repo components documented? | document what is in this repo; summarise and link the rest | applied |
| Q4 | non-blocking | How is 5/5 recorded and who merges? | evidence-linked checklist in the PR body; merge through ship at 5/5 with CI green | applied; PR #50 merged by owner exception, see Q6 |
| Q5 | BLOCKING, per change | provider-select: `actor` and `actor_permission` are now ignored and the gate checks github.actor via gh api (fail closed) | keep the security fix; migration note in docs/provider-select-migration.md; no tag cut | APPROVED 2026-12-16 (owner, HITL Q5) |
| Q6 | record | PR #50 merged with gh pr merge outside ultrathink-ship, under the owner's HITL answer "Merge on receipts (owner exception, as #42/#48)". Reviewer 3/5, driver 0/5 at merge. No branch protection existed to bypass. | disclosed on PR #50 before merge | recorded |
| Q7 | escalation | PR #51: the Muse fix loop pushed 17 "address review findings (round 1)" commits (10 after my merge 17ed859), touched a generated artifact in 14 of them, and produced no verdict. Each push cancelled the previous run. | cancelled run 49806909125; removed the artifact; no further pushes | HOLD 2026-12-16 (owner), superseded: PR #51 merged under H-H (see STATE) |
| O1 | open gate | Three-bot activation: budget ceiling, opt-outs, terms (docs/three-bot-activation.md section 0). Blocks the REVIEWER_REF bump. | none | DEFERRED 2026-12-19 (owner HITL): hierarchy stays inert; §0 values still owed |
| O2 | open gate | Required check `Red Team`. Main has no branch protection to attach it to. | none | APPLIED 2026-12-19 (owner HITL): protection exists; required checks `Red Team` and `Policy checks (pins + workflow hardening)` |
| O5 | open gate | Open PR collision check | done in Expansion run; PR #46 overlap noted | closed |
| O6 | BLOCKING | Re-review owed: #61 (d0e5407), #62 (95c59cd), #63 (ca80542), detections #8 (aaf059b) and #9 (81cf1b5) merged under Y6 without a completed review. #62 changes CI workflows and credential handling, so the Y6 exception does not cover it as a precedent. | Until each head has a 5/5 review recorded here (#62 first), nothing further relies on those heads: no new pins to them, no tag or release cut from them, no work built on them, no milestone complete. A human reviewer clears this before 2026-12-21; Muse after the quota reset otherwise. Audit row MILESTONE-AUDIT G9 and SYNC-QUEUE item 6 track it. #62 re-review started 2026-12-19 (CI agent pass on 95c59cd, not a 5/5 and not a substitute for one): it found that the "model step never sees the write token" isolation does not hold. In detection-author.yml and intel-intake.yml, `muse exec` runs in the same job with write access to `work/`, so a prompt-injected model (intel content is external input) can plant `work/.git/hooks/*` or `work/.git/config` entries (`core.hooksPath`, `core.fsmonitor`, `include.path`), or leave a background process, that runs in the later push step holding GH_TOKEN (contents and pull-requests write); the diff allowlist reads `git status`, which never sees `.git/`. Fix required before #62 can score 5/5: push from a separate job that applies the validated draft (artifact) to a fresh checkout. #61, #63, detections #8 and #9 not yet re-reviewed | OPEN; #62 has an open finding |

## Decisions added after the judge review (2026-12-16)

| ID | Kind | Question | Recommended default | Status |
| --- | --- | --- | --- | --- |
| Q8 | BLOCKING for CI behaviour | Add concurrency groups to the 37 workflows that have none? It changes CI: cancel-in-progress would cancel runs that now finish. | add to pull_request workflows only, cancel-in-progress true; leave detection, release and deploy workflows as they are | APPLIED 2026-12-16 to the three PR workflows; muse-review excluded (review gate) |
| Q9 | policy | Dedupe the provider-select copies (point the in-repo callers at actions/provider-select, drop the sync check)? | defer to the later dedupe wave; the sync check keeps the copies identical until then | DONE: PR #53 (dd136c8), genuine 5/5 |
| Q10 | policy | Run zizmor and gitleaks in CI with pinned binaries? Neither is installed here, so the gate is NOT RUN. | add both in a follow-up PR with pinned versions and a required-check-free job first | DONE: PR #52 (237d629), report-only |

## Owner answers, 2026-12-16 (HITL form)

- PR #51 disposition: hold. No merge until a person reviews the bot commits and the Muse driver defect is fixed. The PR has no verdict.
- provider-select actor change (Q5): approve. The fail-closed gate stays. A new major tag is cut with the release that carries it.
- Scope and breaking changes (Q1, Q2): confirm. This repository only; no breaking changes except Q5.
- Workflow concurrency (Q8): PR-triggered workflows only, cancel-in-progress only for pull_request events. Applied to provider-select-tests, red-team and validate. The review gate (muse-review.yml) is excluded because cancelling its runs would change the gate.
- Still open: Q9 (dedupe), Q10 (zizmor and gitleaks), O1 (three-bot budget and opt-outs), O2 (required check: main has no protection to attach it to).

## Open decisions, 2026-12-16 (poteto pass 5)

Recommendations, not applied. Status PENDING owner for every row.

| ID | Question | Options | Recommended |
| --- | --- | --- | --- |
| H-A | Bot loop on PR #51 (merge blocker). At the pinned reviewer commit 290ceaff the fix push runs inside the loop (`src/ship/muse-ci.ts:887`), the verdict posts after the loop (`:929`), and the concurrency group cancels the pushing run. | (1) gate: `cancel-in-progress: false` on `muse-review.yml`, its template and its reusable copy; (2) driver change in claude-ultrathink, which cannot reach PR #51 until `REVIEWER_REF` is bumped (O1 blocks that); (3) keep the hold | (1). The loop then runs to convergence, so the owner reviews the final commits |
| H-B | Concurrency on the four PR-triggered caller templates (`ci-standard`, `detection-pipeline`, `muse-triage`, `red-team`) | (1) add, with `cancel-in-progress` only on `pull_request`; (2) leave consumers unchanged | (1) |
| H-C | Scope of P4 and P5: diagrams and tests beyond the toolkit spec | (1) toolkit scope as written: seven named components, no composite or workflow diagrams, no tests for the seven untouched composites; (2) expand to nine composites and 39 workflows, plus tests | (1). Option 2 is a separate milestone |
| H-D | Q10: zizmor and gitleaks in CI | (1) follow-up PR, both report-only and not required; (2) gitleaks blocking now, zizmor report-only; (3) defer | (1) |
| H-E | install-omp-cli pinning (toolkit open risk 1): the installer script is fetched unpinned from omp.sh | (1) keep as a documented open risk; (2) vendor the installer with a digest; (3) download the pinned release asset with a digest | (1) for this PR |

Not decided here, owner or admin actions: O1 (three-bot budget and opt-outs, blocks the `REVIEWER_REF` bump), O2 (branch protection on `main`), Q9 (dedupe), the exhausted OpenRouter credit (the judge is unavailable; the ship gate is advisory), and the hold on PR #51.

## Owner answers, 2026-12-16 (poteto pass 5 form)

| ID | Answer | What happens on this branch |
| --- | --- | --- |
| H-A | gate | Applied: `cancel-in-progress: false` on `.github/workflows/muse-review.yml`, `workflow-templates/muse-review.yml` and `.github/workflows/muse-review-reusable.yml`. A run that pushes a fix now posts its verdict. The loop runs to convergence; the owner reviews the final commits. |
| H-B | add | Applied: concurrency on `workflow-templates/ci-standard.yml`, `detection-pipeline.yml`, `muse-triage.yml` and `red-team.yml`. `cancel-in-progress` only for `pull_request`. |
| H-C | toolkit scope | Recorded: no composite or workflow diagrams; no tests for the seven untouched composites. P4 and P5 close at this scope. |
| H-D | follow-up PR, report-only | Prepared on a local branch from `origin/main`, not pushed. It opens after PR #51 merges, so it does not run under the current gate, which cancels pushing runs. |
| H-E | keep | Recorded as a documented open risk. No change. |

Still open (owner or admin): O1 (three-bot budget and opt-outs; blocks the `REVIEWER_REF` bump), O2 (branch protection on `main`), Q9 (dedupe), the exhausted OpenRouter credit (judge unavailable), and the person review of bot commits required before PR #51 can merge.

## Review findings on PR #51 after H-A (2026-12-16)

The first review under the H-A gate posted a verdict (3/5, round 1). The fix loop was not entered: the App token cannot push workflow-file changes, and this PR touches them. So the bot will not push fixes here; each push is a re-review.

| ID | Finding | Status |
| --- | --- | --- |
| F-1 | Summary and stdout percent-encoded values | fixed: flattened to one line; tests updated |
| F-2 | force_provider error printed a Python list repr | fixed |
| F-3 | actor rule allowed consecutive hyphens | fixed; rule matches GitHub logins |
| F-4 | red-team (workflow_call) concurrency group keyed on caller name and ref | fixed: run_id for non-PR events |
| F-5 | stale review runs are no longer cancelled (the H-A consequence) | OPEN: owner decision H-F |

H-F, decision needed. The H-A gate queues runs in one group. A run that is already in progress finishes; a newer run waits and posts last, and GitHub replaces any queued run with a newer one. So the newest head's verdict is the last to post. The merge gate reads the check run on the current head, so a stale verdict cannot satisfy it. The cost is one stale review that runs to completion. Options:

1. Accept F-5 as a documented residual of H-A. The reviewer score stays below 5/5 until the finding closes, so a merge needs an explicit owner exception, as for PR #50.
2. Revert H-A and wait for a driver change that posts before pushing, which needs the REVIEWER_REF bump (O1 blocks it).
3. Keep H-A and do not merge PR #51.

## Verdict on ec84d89 (2026-12-16)

Self-assessed 4/5; driver score 3/5 with 8 minor and 1 nit open. The fix loop was not entered, because the PR touches workflow files.

- F-1 to F-4: fixed in ec84d89. The ledger still carries them with the old line references and reports "0 addressed". Closing them needs a re-check of the new code, which this PR's fix loop cannot do. The verdict already marks an escalation to a Session Lane (Wonder).
- F-5 to F-8: the H-A trade-off (a stale in-progress run finishes). Decision H-F.
- F-9 (muse-triage: issues events shared one group with cancel-in-progress false): fixed, and the same class everywhere. GitHub replaces a pending run in a shared group with a newer one, so a shared group can drop a triage or a post-merge validation run. Every non-PR group now uses run_id. Changed: validate.yml, provider-select-tests.yml, the four templates and red-team.yml.

## Owner answers, 2026-12-19 (gsd-poteto orchestration form)

Standing instruction for this run: merge to `main` skipping the Muse code review. Recorded on each PR body.

| ID | Question | Answer | Result |
| --- | --- | --- | --- |
| Z1 | Dependabot #45, #46, #47 | squash-merge all three | merged (3205e6a, 398022f, 06088d1); policy checks were green; the actions bumps include a major (`download-artifact` 7 to 8.0.2) that no PR workflow exercises (only the opt-in `fix-pr` job of `supply-chain-pin-audit.yml` uses it). **Not verified**; tracked as an open item in HANDOFF.md until a `fix-pr: true` run is green |
| Z2 | Stale stack #43 to #44 to #49 | close, do not merge | closed with a comment; branches kept for recovery |
| Z3 | Detections #5, #1, #2 (recorded human-merge-only) | merge | merged in order #1, #5, #2 (6374c14, 944cdc7, 4d9dec0); #2's pins moved from PR #28's head to its merge commit 97e7a01 first. Follow-up defect: detections PR #6 |
| Z4 | Branch protection on `main` (O2) | apply | existing protection already required `Red Team`; added `Policy checks (pins + workflow hardening)`. `test` not added: it is path-filtered and would block unrelated PRs. `enforce_admins` stays off |
| Z5 | O1 three-bot budget, opt-outs, terms | defer | recorded; blocks milestone complete (MILESTONE-AUDIT G1) |

## Owner answers, 2026-12-19 (second orchestration, Detection-as-Code)

Instruction: improve Detection-as-Code; merge via PR with Muse review at 5/5 and all CI green.

| ID | Question | Answer | Result |
| --- | --- | --- | --- |
| Y1 | Driver capped at 4/5 by the ai-security infrastructure failure | admin-merge as a recorded exception when that is the sole cap | applied to PR #60 (reviewer 5/5, all findings closed) |
| Y2 | PR #60 (SomeRandmGuyy) | include, merge first | merged fb9b258; the author had already reduced it to comments plus a pin hold |
| Y3 | DaC lanes | harness, workflows, corpus and packs | all three done: #61, #62, detections #8 |
| Y4 | Detections merge | same gate, then merge | merged aaf059b |
| Y5 | Stale Linear items SPE-46252/53/54/55/59 | close with evidence | closed with comments |
| Y6 | Muse cannot score (quota until 2026-12-21; Claude, DeepSeek, Qwen and OpenRouter legs fail) | admin-merge now as a recorded exception | applied to #61 (d0e5407), #62 (95c59cd), #63 (ca80542), detections #8 (aaf059b) and #9 (81cf1b5). Not a 5/5: each PR body and comment says so. Muse's one real round on #61 and #62 found a YAML merge-key regression, a missing `needs: mode`, an argv credential, rename parsing and a decimal threshold; all fixed before merge. Governance defect: the required review gate was bypassed, including on security-sensitive #62 (CI workflows, credentials). Not a precedent; reliance on these heads is held by the BLOCKING gate O6 until re-review |
| Y7 | ship assess: GSD roadmap 0/8 | waive for this run (`--ignore-gsd` semantics) | the milestone close stays held; the PRs are not the close |

## Run 8 batch (2026-12-20)

Instruction: orchestrate the Code Actions forensic upgrades; merge via PR with Muse 5/5 and green CI.

| ID | Question | Answer | Result |
| --- | --- | --- | --- |
| R8-1 | How to treat the 5/5 gate while Muse is down (quota until 2026-12-21) | admin-merge on green CI as recorded exceptions | applied to detections #10 (merged), detections #11 and .github #65 at merge; each merge comment carries the record. Not a 5/5: all three failed Muse with no score |
| R8-2 | Re-pin `/opt/org-github` (production evaluator) now | yes | done: 252339d to 4caefd7; same pack_hash; manual run errors=0 |
| R8-3 | detections CODEOWNERS | both org admins | detections #10: `* @SomeRandmGuyy @hadidbilla`; GitHub reports 0 errors |
| R8-4 | Protect detections main | yes, after #10 | applied: PR required, `validate / Detection pipeline (stages 1-6)` required, force-push off, enforce_admins off. `pack-validate` not required yet: it was path-filtered; detections #11 removes the filter |
| R8-5 | Scope of design-first items | build U7 and a first U9 pack; U10, U11 as designs | built (.github #65, detections #11); not installed on the VPS |

O6 now lists: .github #60 to #65 and detections #8 to #11.


## Run 9 (2026-12-21)

| # | Decision / record | Effect |
| --- | --- | --- |
| R9-1 | Owner instruction: merge this run's PRs on green CI with Muse review skipped. Eleven independent reviewer agents audited the exception-merged heads first; their confirmed findings are fixed in these PRs | Review of record for Run 9; G10/O6 re-review debt unchanged for older heads |
| R9-2 | `pack_hash` now covers `packs/**/*.json` (except schema) and `deploy/pack-bindings.json`, sorted by repo-relative POSIX path | One recorded hash break at deploy; G13 closed |
| R9-3 | ReDoS guard counts only unbroken runs of multi-repeats: literals between repeats bound each one. The first pass flagged the corpus rule `linux_ssh_accepted_login_unlisted_source` ([^ ]+ ... [^ ]+); adjacent-run counting passes it and still rejects \d+\d+\d+\d+ and .*.*.*.* | Guard matches the finding's polynomial shapes without false-positiving ordinary patterns |
| R9-4 | VPS installs remain owner-gated (G12): units and runbooks merged, nothing installed by this run | Production still evaluates the frozen sample inbox until the owner installs |


## Run 10 (2026-12-21)

| # | Decision / record | Effect |
| --- | --- | --- |
| R10-1 | Owner authorised the VPS installs ("install the VPS units and keep everything green on main"), lifting the deploy pause for these units only | Run 10 installs proceeded as above; no other deploy authority implied |
| R10-2 | State ownership resolved as `root:detections` (2770 dir, 0660 files): capability-dropped root producers need root-owned files; the evaluator shares via group + setgid | Supersedes the detections README's detections-owned install text (#13) |
| R10-3 | No new credential files created: producers/publisher use root's stored gh login (token env files stay optional for a future scoped token) | The host's gh PAT scopes are unchanged; rotating to scoped tokens remains available |
| R10-4 | Webhook receiver deferred: needs an owner-chosen TLS hostname + DNS + cert, then org webhook creation | Receiver stays uninstalled rather than half-configured; exact prerequisites in STATE Run 10 |


## Run 11 (2026-12-21)

| # | Decision / record | Effect |
| --- | --- | --- |
| R11-1 | Owner instruction: merges only on recorded Muse 5/5 + green CI, no exceptions this run | #85 left open at the driver gate despite green functional CI and self-5/5 round 3 |
| R11-2 | U1 burn-down method: recreation PRs (base=squash parent, head=squash merge), fixes landed on main then cherry-picked to the throwaway head | #60/#63/#64 recorded 5/5; #62/#66/#67 dispositioned with survivors fixed on main (#76/#84/#86/#87 lineage) |
| R11-3 | Dependabot bot PRs: maintainer push to the branch unblocked the driver (5/5 on #68); org Dependabot secrets still unenrolled | Bot-PR Muse remains fragile by GitHub secret withholding; enrolment names listed on #68 |
| R11-4 | Template-level Muse findings (marketing #324 F-1..F-7, #82 F-16/F-29..31) are tracked against the org template, not per-repo | SPE-52927 sweep blocked on template resolution; detections sync already done (#15) |
