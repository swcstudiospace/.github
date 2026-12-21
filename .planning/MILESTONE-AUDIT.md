# Milestone audit (Phase 8), 2026-12-19

Scope: Milestone 1 (Expansion, phases 1-6) and Milestone 2 (Toolkit and platform hardening, phases 1-8). Method: re-checked every claim against `git log origin/main`, `gh pr list --state all`, the Linear and Notion state read this run, and local gate runs on the merged head. Verdict: **gaps_found**. Nothing here was completed or archived.

## Verified on main (97eb105)

| Item | Evidence |
| --- | --- |
| PRs #50-#56 merged | `git log origin/main`; #50/#51/#52 by owner exception, #53 genuine 5/5, #54 handoff sync, #55 five-provider chain (with the `REVIEWER_REF` bump b443c3c), #56 quality pass (Muse review skipped by owner instruction) |
| Dependabot #45, #46, #47 merged | owner HITL 2026-12-19; policy checks green on each; Validate on main success |
| Stale stack #43/#44/#49 closed, not merged | owner HITL 2026-12-19; branches kept |
| Detections #1, #5, #2 merged | owner HITL 2026-12-19; callers re-pinned from PR #28's head to its merge commit 97e7a01 |
| `main` protection | required checks `Red Team`, `Policy checks (pins + workflow hardening)`; no force-push, no deletion; `enforce_admins` off |
| Detections callers fixed | Post-merge defect found by this audit: the four callers capped the token at `contents: read` while the reusables request write scopes, so `Deploy & drift` on 4d9dec0 ended in `startup_failure`. Fixed in detections PR #6 (caller jobs declare the requested permissions) |
| Gates on the merged head | policy tests 16, detection-pipeline 65 (65 with Sigma, 6 skip without), setup-core 7, provider-select 56 OK; pins OK 54 files; hardening OK 40 workflows; Red Team 8/8; actionlint 0 non-noise findings; zizmor active 64 (0 high, 2 medium) |

## Gaps (each blocks "complete")

| # | Gap | Owner | Why it blocks |
| --- | --- | --- | --- |
| G1 | O1: `docs/three-bot-activation.md` §0 (budget, opt-outs, terms) blank; hierarchy inert | human | deferred by owner 2026-12-19; STATE says audit/complete wait for the activation train |
| G2 | O3: settings baseline adoption (§14.5) | human | open; report-only stands |
| G3 | O4: `detections` visibility for in-CI proof (private-repo Actions minutes billing block noted on detections PR #2) | human | open |
| G4 | Wave 6 (SPE-47685): GitHub App setup click for Sandchest | human (Ove) | the only remaining step |
| G5 | Wave 7 (SPE-47689) closeout: full inventory re-run vs finished repo, `DELIVERY.md` receipts | agent after G1-G4 | sequenced after Wave 6 |
| G6 | zizmor: 2 medium (`muse-review.yml:88`, `muse-review-reusable.yml:108` checkout credential persistence) | agent with a push-path proof run | those jobs push fixes |
| G7 | `omp.sh` installer unpinned (H-E) and untested composites (H-C) | owner decision stands | recorded risk, not a defect to fix here |
| G8 | GSD artefacts: Expansion phases hold only `PLAN.md`; no `REQUIREMENTS.md`, `MILESTONES.md`, per-phase SUMMARY/VERIFICATION | agent | the GSD complete step cross-references these; backfill is paperwork over merged work and is not done here |

## Phase 8 steps

1. Audit: this file.
2. Complete: **not run**. `gsd-tools milestone complete` archives and tags and is irreversible; G1-G4 are open.
3. Cleanup: **not run**; follows complete.

## Addendum 2026-12-19 (Detection-as-Code pass)

| # | Gap | Owner | Why |
| --- | --- | --- | --- |
| G9 | The five PRs of this pass merged without a Muse 5/5 (quota); the review gate was bypassed, including on security-sensitive #62. Re-review is BLOCKING gate O6: no further reliance on the heads (pins, tags, dependent work, milestone complete) until each has a recorded 5/5, #62 first, by a human reviewer before 2026-12-21 or Muse after. The first #62 pass (2026-12-19, CI agent, not a 5/5) found the model step can reach the push step's write token through `work/.git` hooks or config or a lingering process (detection-author, intel-intake); a separate push job is required before #62 can score 5/5 | agent, human reviewer | open; HITL O6 (exception Y6), SYNC-QUEUE item 6 |
| G10 | DaC items deliberately left: negated-clause absent-field semantics, shadow-signal promotion, hash-pinned installs, App-token bot PRs, web3 baselines | human decision | each changes alerting or needs a secret |

## Addendum 2026-12-20 (Run 8)

| # | Gap | Owner | Why |
| --- | --- | --- | --- |
| G10 | O6 re-review list grew: .github #60 to #65 and detections #8 to #11 merged without a Muse 5/5 | agent after the quota resets | review gate bypassed by recorded owner exceptions (HITL Y6, R8-1) |
| G11 | The fallback review legs do not rescue a Muse outage. Last run on .github #65 (REVIEWER_REF 5a16401e): claude returned a credit-exhausted error; deepseek returned HTTP 200 with empty `content` and only `reasoning_content`; qwen reported `permission_denials` with `num_turns: 0` | human (credits) and agent (driver) | re-review after 2026-12-21 can still end with no score |
| G12 | Owner-gated VPS installs: producers, dead-man, new evaluator runner, second harness re-pin (`docs/dac/vps-install.md`, `ops/vps/README.md`) | human | until installed the inbox stays frozen and the packs are not evaluated |
| G13 | `pack_hash` omits packs, so pack drift is invisible to the deploy record | agent, with a recorded hash break | changing it breaks hash continuity |


## Addendum 2026-12-21 (Run 9)

| # | Gap | Owner | Why |
| --- | --- | --- | --- |
| G13 | CLOSED by Run 9: `pack_hash` covers packs and pack-bindings; the hash break is recorded (R9-2) | agent | done |
| G14 | VPS production path still not live: producers, evaluator runner, dead-man, soak publisher, canary and webhook receiver are merged but not installed (G12 restated with the new units) | human | deploy pause; until installed the inbox stays frozen |
| G10 | Unchanged by Run 9: Muse skipped again by owner instruction (R9-1); independent agent review substituted | agent after quota/credits | 5/5 standard still not recorded for #60-#66, detections #8-#13 |
