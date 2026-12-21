# State

## Position

Milestone: **Code Actions Expansion — 3-Bot Review, Detection-as-Code,
Red Team CI/CD** (extends Linear P-SPE-15; Ultrathink graph
`ut-138515c6d5-13da9184`, SPE-48827…48884). All 6 GSD phases built
locally 2026-12-14 (Poteto `execute-wave` inline — sandbox has no
task dispatch/git/gh/python and cannot read the Ultrathink
stateFile: `Permission denied`). Uplift clarifications resolved same
day (register U1–U5). Phase states: 01–05 *built locally, awaiting
ship PR*; 06 *packet ready* (`.planning/HANDOFF.md`):
kickoff → Step 2 verify → branch/commits → trackers link/close →
**ultrathink-ship** → U4 enforce flip inside the PR. Nothing is
merged; nothing below claims otherwise.

## U-decisions binding the ship (2026-12-14)

- **U1** Production diffs to Qwen/OpenRouter authorised for all
  in-scope repos — activation gated on the §0 record in
  `docs/three-bot-activation.md` (budget/opt-outs/terms to fill; O1).
- **U2** `.planning` + merged git are truth; Linear tracks, Notion
  mirrors; SPE graph linked, zero duplicates.
- **U3** Red Team passive fixtures only (no active simulations).
- **U4** Enforce in this ship: report→enforce flip **inside the PR**
  after first green 8/8 + green enforce dispatch (handoff §5b);
  supersedes H3's one-week L1 wait, lowers no standard.
- **U5** Ordered fallback review (not sequential panel); planner
  panel/aggregator assumption superseded.

## Proof levels (precise)

- **Detector logic: proven in-sandbox.** Inline-identical copy of
  shipped detectors over shipped fixtures' trigger lines
  (grep-verbatim bytes): **8/8 CAUGHT, exit 0**. Caveat: sandbox uid
  cannot read realm-written `0600` files, so `node red-team.mjs`
  first executes at handoff Step 2 / CI. Bytes: `red-team.mjs`
  `f368962c3718b644…`, `red-team.cases.json` `6a969f35b5d1f862…`.
- **New workflows: static-proven** (grep over shipped bytes: SHA
  pins, fork guards, timeouts, read-only top-level). Python guards +
  actionlint prove host/CI. JSON parse rides Step 2 (same `0600`
  limit).
- **Three-bot hierarchy: inert** until ultrathink driver +
  `REVIEWER_REF` train (activation runbook; needs O1 record).
- **Discovery gaps open:** SPE-48839 (`gh api` protection/rules,
  secret-name list) and PR #49 collision check (O5) — handoff
  Step 0/2 commands recorded; UNVERIFIED until run host-side.

## Engineering principles applied (Poteto)

*Smallest change* (no new reviewer/panel; additive validate job) ·
*name the data shape first* (cases + pack schemas before runners) ·
*deletion before addition* (no FUNDING.yml, no duplicate
ci-quality/ci-security files — existing standards reused) ·
*prove against the real artifact* (grep-verbatim bytes into the
harness; every sandbox-unprovable claim relabelled host/CI proof).

## Open gates (register O1–O5)

O1 activation §0 values · O2 admin required-check application ·
O3 settings baseline adoption §14.5 (report-only stands) ·
O4 detections visibility · O5 PR #49 collision check. Post-ship
trains: driver+REF bumps, detections D1/D2, org rollout wave (§5b.5).
Milestone audit/complete/cleanup only after ship + trains recorded.

## U4 flip evidence (2026-12-16, PR #50)

- Report 8/8 on a real runner: run 49782816049 (`pull_request`).
- Enforce dispatch green on the PR head: run 49784302403.
- Flip commit: `validate.yml` job `Red Team` runs `--mode enforce`; template default `enforce`.
- **Enforcing job, not yet required:** the admin adds `Red Team` to branch protection after merge (O2).

## Run 4 status (2026-12-16)

- PR #50 (Expansion) merged to main at b9df53d under the owner's HITL answer "Merge on receipts (owner exception, as #42/#48)". Reviewer 3/5, driver 0/5 at merge. Main has no branch protection, so the process gate was bypassed, not a protection rule (required-checks.md).
- U4 flip evidence: report 8/8 run 49782816049; enforce dispatch run 49784302403. The Validate run on main (b9df53d) passed.
- PR #51 (toolkit: diagrams, Core docs, component pages, actions) is open against main. The Muse review loop was cancelled; see HITL-LOG Q7.
- Wave 0 artifacts written: baseline/gates.md, baseline/required-checks.md, INVENTORY.md, TRACKER-MAP.md, SYNC-QUEUE.md, HITL-LOG.md.
- Not done: per-component coverage for composites and workflows (docs/coverage-checklist.md names the gaps); Actions upgrade beyond provider-select and setup-core; code-quality pass; GSD phases for the current milestone (none exist in .planning); milestone audit, complete, cleanup.

## Run 4, after the owner's answers (2026-12-16)

- PR #51 is on hold: no merge until a person reviews the bot commits and the Muse driver defect is fixed.
- The provider-select actor change is approved (Q5). Scope and breaking-change defaults are confirmed (Q1, Q2). Concurrency is applied to the three PR-triggered workflows (Q8).
- Still open: Q9 (dedupe), Q10 (zizmor and gitleaks), O1 (three-bot budget and opt-outs), O2 (required check; main has no protection).

## Run 5 (2026-12-16, poteto pass 5)

- Scans run: zizmor 1.33.1 (83 active, all on code already on `main`) and gitleaks 8.30.1 (clean). See `baseline/scans.md`.
- Toolkit spec checked (V1 to V4). One stale catalogue row fixed (provider-select).
- Owner answers H-A to H-E recorded in `HITL-LOG.md`. Applied on this branch: H-A (review gate `cancel-in-progress: false`) and H-B (concurrency on four PR-triggered templates). H-C and H-E: no change. H-D: follow-up report-only PR prepared locally; it opens after PR #51 merges.
- Ship status: the GSD phase-count gap no longer appears. Current gap: the OpenRouter credit is exhausted, so the judge is unavailable (advisory).
- PR #51 stays on hold: no merge until a person reviews the bot commits. The branch is pushed so that H-A takes effect, since a pull_request run uses the workflow file from the PR head.

## PR #51 merged (2026-12-16)

- PR #51 merged to `main` at e5d4cf2 by owner exception H-H, pinned to the reviewed head 78e7adc. The Muse gate was not passed (last verdict 4/5 self-assessed, driver 3/5). Minor findings F-1 to F-11 are recorded in `HITL-LOG.md`; the stale-run residual is accepted under H-F.
- This branch is the H-D follow-up: report-only zizmor and gitleaks. It opens after PR #51, as decided.

## Run 6 (2026-12-19, gsd-poteto orchestration)

- Main at 97eb105. Merged: dependabot #45-#47, quality pass #56; detections #1, #5, #2. Closed unmerged: #43, #44, #49 (owner decision Z2). Detections PR #6 fixes the caller permissions defect found after merge.
- `main` protection now requires `Red Team` and `Policy checks (pins + workflow hardening)`.
- Quality pass (PR #56): zizmor active 83 to 64 (high 13 to 0, medium 8 to 2); actionlint 1.7.12 sha256-pinned gate in Validate; detection-pipeline (65) and pin-guard tests in CI; report-only zizmor job no longer fails when the highest severity drops below high (exit 13).
- Trackers reconciled to merged truth: Linear Expansion nodes n1, n2, n3, n4, n6, n7 and Toolkit nodes SPE-50942 to 50948 closed with their sub-issues; SPE-48828 (n5) and SPE-50949 (n8) stay open. Notion mirror sync recorded in SYNC-QUEUE.md.
- Phase 8: audit written (MILESTONE-AUDIT.md, `gaps_found`). Complete and cleanup not run (irreversible; O1 deferred, O3/O4 and the Wave 6 click open).
- Not done and not claimed: O1 values, O3, O4, Wave 6 GitHub App click, Wave 7 closeout, the two Muse-review checkout findings (they push), `omp.sh` pin (H-E), composite tests (H-C).

## Run 7 (2026-12-19, gsd-poteto, Detection-as-Code)

- Merged to main: #60 (review chain), #61 harness (fail-closed evaluate, Sigma value semantics, strict inputs, ReDoS guard, honest coverage), #62 workflows (no credentials in the agent step, draft diff allowlist, split deploy, honest soak), #63 coverage-comment fix. Detections: #8 corpus and pack runner, #9 re-pin to the hardened reusables.
- Proof on the real artifact: the hardened pipeline passes all six stages on the detections corpus in CI, the coverage comment posts (11 techniques at quality 3, was all 2), and `Deploy & drift` runs the split record job green on main.
- Review gate: Muse unavailable (quota until 2026-12-21). Five PRs merged as recorded owner exceptions (HITL Y6), not at 5/5; that bypassed the required gate, including on security-sensitive #62. Re-review is the BLOCKING gate HITL O6 (audit G9, SYNC-QUEUE item 6): nothing further relies on those heads until each has a recorded 5/5, #62 first.
- Not done: absent-field semantics for negated pack clauses (alerting change), shadow-signal promotion gate, hash-pinned toolchain install, bot PRs from GITHUB_TOKEN do not trigger `validate` (needs an App token), web3 baselines, evaluator per-batch table reuse, logsource.service gating in replay. Milestone complete stays held (O1, O3, O4, Wave 6).

## Run 8 (2026-12-20): Code Actions forensic follow-through

Owner decisions (HITL-LOG R8-1 to R8-5): merge on green CI as recorded exceptions while Muse is down; re-pin the VPS harness now; both org admins own detections review; protect detections main; build U7 and a first U9 pack.

Done and read back: `/opt/org-github` at 4caefd7 (evaluator logged the same pack_hash, errors=0); detections CODEOWNERS valid (0 errors) and `main` protected; Linear and Notion programmed for Phase 9.

Found live, not in the forensic: the 8 JSON packs were never evaluated in production (the runner only calls `pipeline.py evaluate`); the verdicts file held 57 lines for 3 distinct verdicts; `pack_hash` covers Sigma rules and `deploy/bindings.json` only, so packs have no drift identity; the five-bot review legs fail independently of the Muse quota (MILESTONE-AUDIT G11).

Open: O6 re-review (now also .github #65 and detections #10, #11), O1, O3, O4, the Sandchest App click, and the owner-gated VPS installs (producers, new evaluator runner, dead-man, second harness re-pin).


## Run 9 (2026-12-21): forensic fixes, quality gate, corpus expansion

Owner instruction for this run: merge via PR on green CI, Muse review skipped. Independent
agent reviews (11 reviewers over the exception-merged heads) are the review of record
(HITL-LOG R9-1); Muse 5/5 re-review of #60-#66 and detections #8-#13 remains owed (G10).

This PR (.github): fail-closed harness hardening (per-event isolation, NUMERIC comparisons,
parsed-tree ReDoS guard, pack_hash now covers packs and pack-bindings - one recorded hash
break, G13 closed); policy guards parse YAML instead of lines (flow style, anchors and
block-scalar bypasses closed); composite actions shell-free where config was interpolated;
producers trust kernel journal fields, not SYSLOG_IDENTIFIER, with overflow events;
webhook receiver plus journald/GitHub Actions producers; dead-man checks per-source inbox
freshness with one issue per failing check; soak report publisher (the evidence
`promote-check` now requires); canary; deploy/promote workflows re-prove the tree they push
and refuse demote-by-edit; hash-locked toolchains (`requirements.in` + compiled
`requirements.txt` for the detection pipeline and `tools/quality`); ruff + mypy gate in
Validate (`pyproject.toml`, 0 findings); duplicated test copy removed (it shadowed 120+
tests that never ran).

Detections PR: 6 new Sigma rules (SSH accepted-login from unlisted source, docker privileged
run, audit-watched persistence write, out-of-tree kernel module, unbaselined systemd unit,
reverse-shell/exfil command line) and 11 new packs (GitHub webhook admin-event family plus
workflow-file-pushed, deploy-key, publicized, self-hosted runner; stack queue actor mismatch
and unbaselined workflow run); pack_runner absent-field-under-negation semantics fixed
(absent field never satisfies any clause, including negated ones); bindings for all 21 packs;
coverage layer regenerated. All six harness stages and pack validate/run green locally and
in CI; evaluator smoke on a scratch inbox fired the SSH burst pack once and deduped the rerun.

Not done, not claimed: VPS installs of producers/evaluator/dead-man/soak/canary/webhook
(G12, owner-gated; runbooks in `tools/detection-pipeline/deploy/` and detections
`ops/vps/README.md`), so the live inbox is still the frozen sample and no pack is yet
evaluated in production; promotion of any binding out of shadow (needs soak evidence from
the publisher once installed); Muse 5/5 re-review (G10/O6); Sandchest GitHub App click
(SPE-47685); automation App identity (U10 design only); milestone complete/cleanup held.


## Run 10 (2026-12-21): VPS installs live

Owner authorised the installs this run ("install the VPS units and keep everything green
on main"). Installed and proven against the real host, in order:

- Checkouts re-pinned: `/opt/org-github` to `9ee9558`, `/opt/detections` to `57f2ffe`
  (both clean-tree resets with read-back). Rollback copies at
  `/root/detections-evaluator-rollback/`.
- Evaluator: repo-managed runner + sandboxed unit as user `detections`. First run:
  `pack_hash=7f59521d...` (the R9-2 recorded break, now live), 18 rules + 21 packs bound,
  legacy verdicts deduped by recomputed keys (0 written, 3 deduped). Steady state on
  rerun: 0 written, 117 deduped.
- Journal producer (5 min): first run scanned 7,608 journal entries, appended 8 matched
  events; inbox grows from real journald traffic.
- Actions producer (10 min): first run 165 runs seen, 148 appended from both repos
  (after #72 dropped the `attempt` gh field this `gh` rejects).
- Canary (daily 02:30 UTC): 164 positive-fixture events appended on first run; the next
  evaluator cycle fired 51 Sigma + 58 pack verdicts, proving detections fire live.
- Dead-man (15 min): first run all checks OK (evaluator, both producers, inbox freshness,
  verdicts baseline 249 lines, Sandchest health 200, disk 96% recorded).
- Soak publisher (daily 04:30 UTC): report published to detections#14 (single upsert
  issue). Every binding correctly WAIT: real-event volume and producer-health windows
  are still accruing from a cold start.

Integration fixes merged first: #71 (shared 0660 state mode `root:detections` so
capability-dropped root producers and the unprivileged evaluator can share the inbox;
rewrite path now applies the mode; token env files optional), #72 (gh `attempt` field),
#73 (soak unit gh-config visibility), detections #13 (install ownership corrected).

Not installed: the webhook receiver. Missing owner decisions: the public TLS hostname
(and DNS + certificate) for the nginx include in `deploy/nginx/detections-webhook.conf`,
and creating the org webhook (secret file + GitHub settings) once that hostname exists.
Unit and nginx conf are merged and ready; nothing was installed half-configured.

Production now evaluates real journald + GitHub Actions events hourly in shadow mode.
Nothing is promoted out of shadow: `promote-check` consumes detections#14, which shows
WAIT until volume/health windows fill.


## Run 11 (2026-12-21): re-review burn-down, re-pins, dependabot

Owner instruction: continue programming, advise a webhook URL, merge via PRs achieving
Muse 5/5 with all-green CI (no exception merges this run).

Recorded 5/5 (reviewer + driver, run logs): org #68 (dependabot pip bump, merged by the
driver itself), #76 (double-brace contexts + clean() escaping + single-brace guard),
#84 (summary credential scan), #86 (summary type refusal, intake exclusive write, draft
path validation); detections #15 (SPE-52916 org re-pin to 3476987 + five-bot caller sync)
and #16 (dependabot.yml added — the repo had none). Recreation re-reviews (throwaway
base=parent, head=squash-merge): #60, #63, #64 recorded 5/5 (PRs #77/#79/#80, closed);
#65 self-5/5 driver 4/5 on two detection-design minors (#81, closed as backlog);
#62 dispositioned (11 of 12 findings already fixed by later work, F-4 in #76; #75);
#66 three rounds, 12 addressed, remainder template-level/hardening backlog (#82);
#67 findings fixed in the #85/#87 lineage (#83); #61 infra-failed twice pre-verdict (#78).

Open at the gate, deliberately not merged: #85 (six rounds; driver ledger carries stale
F-3/F-4 describing removed code and token-scan demands oscillate broader/narrower —
owner call on the driver gate) and #87 (round 2 queued; round-1 minors F-1/F-2/F-3
addressed in-branch). SPE-52927 exemplar (spectrumwebco-marketing #324, still open):
sync mechanics and lint/build green, Muse 3/5 driver 0/5 on template-design findings
(F-1..F-7 against the org template itself) — the ~100-repo sweep is blocked on
template-level resolution, inventoried in SYNC-QUEUE.

Webhook (owner action, advised this run): URL `https://detections-webhook.swcstudio.space/hooks/github`
(matches `deploy/nginx/detections-webhook.conf` location), events organization, member,
membership, team, push, public; secret file `/etc/detections-evaluator/github-webhook.secret`
(0600 root) must match the GitHub org webhook secret. Receiver stays uninstalled until
the hostname/DNS/cert exist.


## Addendum 2026-12-21 (Run 12, template fix)

Org #89 merged at recorded 5/5: template hard-coded model envs removed (verified identical
to pinned driver defaults at 5a16401 in driver source), step-level fork guard added to the
driver step, template setup-node pin aligned. Detections caller byte-synced (#18, recorded
5/5). Marketing exemplar #324 updated to the fixed template: lint/build green, self-5/5,
but that repo's reviewer instance still drivers 1/5 on dispositioned template items
(F-1 stale — guard present at head; F-2 bun --config empirically refuted on Bun 1.4.0;
F-4/F-5/F-6 dispositioned in #89) while the identical file passed driver 5/5 in org and
detections. #324 left open for owner decision; SPE-52927 sweep remains blocked on
reviewer-instance variance, not sync mechanics. #87 round 2 still queued at last check;
#85 remains open at the driver gate (owner call, R11-1).
