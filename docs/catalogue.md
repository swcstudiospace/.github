# The Muse Code Actions catalogue — full record

The org's Actions estate, the 35 entries from the programme design
(DESIGN.md §§4, 7, 11–14; summary in the programme's `CATALOGUE-V2.md`),
plus the review-chain composites added 2026-12-10 and extended to the five-bot hierarchy (Claude and DeepSeek API legs) on 2026-12-18.
The repo README carries the short version; this document is the per-entry
record: where the code lives, what state it is honestly in, and what proof
backs that claim.

**Status vocabulary** — **live**: running in real use today ·
**scaffold**: landed design-stage code, runtime unproven · **built**:
landed in this repo by the Wave 3 build; proof level in the Proof column ·
**designed**: specified, build pending · **wired**: built and connected
to its target system (for the Detection family: the `detections` repo).

**Proof vocabulary** — **live-proven**: exercised by real work ·
**dispatch-proven**: run end-to-end via `workflow_dispatch` / fixture PR
on a scratch surface · **static-proven**: actionlint-clean + YAML/schema
validation only — *not* a runtime claim.

Every entry inherits the platform laws: Spark 1.3 Contributor is the
Actions model; **Muse proposes, deterministic steps dispose**; mutations
land as PRs; the actor is `muse-code-review[bot]`; Spark-lane dead-ends
escalate to the session lane; adoption follows activity. "Split" =
**C** Muse step / **D** deterministic steps / **H** human gate.

## Platform

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Review | per-repo caller from `workflow-templates/muse-review.yml` (ADR-0021) | PR opened/updated, dispatch | C reviews/fixes (three-bot hierarchy: Muse > Qwen > OpenRouter, ordered fallback, split trigger (gate exhaustion-only / advisory any-error), sticky per run — `docs/three-bot-review.md`) · D gates/merges | live | live-proven (org-wide gate; in this repo: PRs #14/#15); the three-bot hierarchy wiring is static-proven only — inert until the REVIEWER_REF bump lands the hierarchy driver |
| 2 | Triage | `.github/workflows/muse-triage.yml` + template | issue/PR opened | C proposes · D applies | scaffold | static-proven |
| 3 | Bug-fix | `.github/workflows/muse-bug-fix.yml` | `muse:fix` label / dispatch | C implements · D tests and publishes · gate merges; one attempt per dispatch, held nodes resumed by re-dispatch | built (Wave 3d) | dispatch-proven machinery (guard/checkout/loop/diagnostic all run end-to-end on the scratch fixture); fix convergence NOT proven — two attempts (60-min timeout; bounded attempt, no verified fix, no verdict recorded). Parked with evidence; see RUNLOG |
| 4 | Feature-request | `.github/workflows/muse-feature-request.yml` | `muse:feature` label / dispatch | C uplifts · H confirms scope | built (Wave 3d) | dispatch-proven (scratch fixture: sub-issues created, uplift comment posted) |
| 5 | Dependabot-fix | `.github/workflows/muse-dependabot-fix.yml` | failing Dependabot PR | C fixes · D re-runs checks and pushes; one attempt per dispatch, held nodes resumed by re-dispatch | built (Wave 3d) | static-proven; first dispatch found the GH_REPO guard defect (fixed, PR #31) — re-proof pending that merge |
| 6 | Docs / Changelog | `.github/workflows/muse-docs-changelog.yml` | `muse:docs` label / release prep | C drafts · D verifies scope | built (Wave 3d) | dispatch-proven (scratch: docs/changelog PR opened) |
| 7 | Work-Order Emission + Drainer | ultrathink driver markers + review host + Substrate queue (§7) | escalation triggers / summons | D transports · session lane works | live | live-proven (substrate PR #295 + host emission landing) |
| 8 | Summons Router | review host label path (§7.2d) | `@muse` mention / `muse: wonder` label | D routes · H authorises by role | live | live-proven for the label path; the `@muse` comment summons awaits an App event subscription (recorded limitation) |

Fix lanes (3, 5) and the Muse credential: it is installed only for the model
step, and Dependabot-fix captures the initial failure in a job with no secret.
Residual: repository code the model runs shares the job with the credential,
and so can anything the setup command left running or changed on that runner.

## Security

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 9 | Detection Author | `.github/workflows/detection-author.yml` + callers in `swcstudiospace/detections` | intel JSON drop / dispatch / label in `detections` | C drafts · D validates/tests · H merges | wired (Wave 5) | — (Wave 5) |
| 10 | Detection Pipeline | `.github/workflows/detection-pipeline.yml` + `tools/detection-pipeline/` | PR in `detections` | D only | built (Wave 3a) | locally proven (all six stages green on the 12-rule seed corpus) + evaluator-proven on the VPS (pack hash, 3/3 true positives); in-CI dispatch pending the detections visibility call |
| 11 | Detection Deploy & Promote | `.github/workflows/detection-deploy.yml` + callers in `swcstudiospace/detections` | merge to `detections` main; shadow-soak expiry | D only | wired (Wave 5) | — (Wave 5) |
| 12 | Detection Tune | `.github/workflows/detection-tune.yml` + callers in `swcstudiospace/detections` | weekly + alert verdicts | C clusters/drafts · D re-proves · H merges | wired (Wave 5) | — (Wave 5) |
| 13 | Intel Intake | `.github/workflows/intel-intake.yml` + callers in `swcstudiospace/detections` | schedule / dispatch | D fetches/dedupes · C maps/summarises | wired (Wave 5) | — (Wave 5) |
| 14 | SAST Finding Triage | `.github/workflows/sast-finding-triage.yml` | CodeQL/Semgrep results | C assesses · D re-scan is the verdict | built (Wave 3b) | dispatch-proven (scratch SARIF fixture) |
| 15 | Secret-Leak Response | `.github/workflows/secret-leak-response.yml` | gitleaks hit / secret-scanning alert | D files · C drafts · H/session executes | built (Wave 3b) | dispatch-proven (scratch gitleaks fixture; incident filed, PD-4 guard held) |
| 16 | Container & IaC Scan Triage | `.github/workflows/container-iac-scan-triage.yml` | Trivy/Checkov results | C assesses · D re-scan is the verdict | built (Wave 3b) | dispatch-proven (scratch Trivy fixture) |
| 17 | Advisory Impact Analysis | `.github/workflows/advisory-impact-analysis.yml` | new advisory / audit failure | C analyses · D verifies | built (Wave 3b) | dispatch-proven (scratch: GHSA-m6qr-m48x-3xhh reachability analysis) |
| 18 | Supply-Chain Pin Audit | `.github/workflows/supply-chain-pin-audit.yml` | monthly + workflow-file PRs | D only | built (Wave 3a) | dispatch-proven (scratch: clean scan + standing issue filed) |
| 36 | Red Team CI/CD | `red-team.mjs` + `red-team.cases.json`, `.github/workflows/red-team.yml` | PRs touching CI/CD + weekly + dispatch | D only | built (expansion) | dispatch-proven (8/8 report and enforce on the PR head); enforcing since the U4 flip, required-check change pending admin (O2) |

## Compliance & policy

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 19 | Policy-as-Code Check | `.github/workflows/policy-as-code-check.yml` | PRs touching workflows/config/policy | D decides · C explains | built (Wave 3a) | dispatch-proven (scratch: Det verdicts correct; Muse explanation posted; fails on violations by design) |
| 20 | Licence Compliance | `.github/workflows/licence-compliance.yml` | dependency changes + monthly | D scans · C drafts options · H decides | built (Wave 3b) | dispatch-proven (scratch licences fixture; compliance issue filed) |
| 21 | Settings & Branch-Protection Drift | `.github/workflows/settings-drift.yml` + `org-settings-baseline.json` | weekly | D only (report-only) | built (Wave 3a) | dispatch-proven (scratch: drift issue filed; report-only — baseline unadopted, section 14 decision 5) |
| 22 | Version-Law Enforcement | `.github/workflows/version-law-enforcement.yml` | PRs in versioned repos | D only | built (Wave 3b) | dispatch-proven (scratch: pass case on the bump PR; fail case on the unbumped range) |

The settings baseline (`org-settings-baseline.json`) is **proposed, not
adopted** — §14 decision 5 is the owner's. Until he adopts it, the drift
action is report-only and its issues cite the baseline as a proposal.

## Release

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 23 | Release Notes Composer | `.github/workflows/release-notes-composer.yml` | release prep / tag | C drafts · D verifies citations | built (Wave 3c) | dispatch-proven (scratch: release-notes PR opened) |
| 24 | Release Gatekeeper | `.github/workflows/release-gatekeeper.yml` | release PR / tag | D checks · C summarises · H releases | built (Wave 3c) | dispatch-proven as a gate (correctly blocked the fixture PR); the changelog wrong-tree defect it exposed is fixed in PR #30 — pass-case re-proof pending that merge |
| 25 | Provenance Verify | `.github/workflows/provenance-verify.yml` | release artefacts published | D only | built (Wave 3c) | dispatch-proven (scratch: unattested asset failed closed, mismatch issue filed) |

## Quality

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 26 | Flaky-Test Quarantine | `.github/workflows/flaky-test-quarantine.yml` | weekly CI-history analysis | D measures · C writes rationale | built (Wave 3c) | dispatch-proven (scratch: quarantine scan completed) |
| 27 | Coverage-Delta Review | `.github/workflows/coverage-delta-review.yml` | PRs in coverage repos | D measures · C judges/drafts | built (Wave 3c) | dispatch-proven (scratch coverage pair; delta comment on the fixture PR) |
| 28 | Performance-Regression Watch | `.github/workflows/performance-regression-watch.yml` | benchmark jobs on main | D measures · C assesses | built (Wave 3c) | dispatch-proven (scratch: 42% regression fixture assessed) |
| 29 | Test-Gap Hunter | `.github/workflows/test-gap-hunter.yml` | large/risky merges, weekly | C drafts · D runs · gate scores | built (Wave 3c) | dispatch-proven (scratch range scan) |

## Operations

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 30 | CI First Responder | `.github/workflows/ci-first-responder.yml` | `workflow_run` failure | C classifies · D re-runs once/records | built (Wave 3b) | dispatch-proven (scratch: diagnosed a real failed run) |
| 31 | Runner & Queue Health | `.github/workflows/runner-queue-health.yml` | hourly | D only | built (Wave 3a) | dispatch-proven (scratch sweep completed) |
| 32 | Cost & Usage Anomaly | `.github/workflows/cost-usage-anomaly.yml` | weekly | D gathers · C narrates | built (Wave 3d) | dispatch-proven (scratch: anomaly scan completed, issue filed) |

## Knowledge

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 33 | ADR Drafter | `.github/workflows/adr-drafter.yml` | PR labelled `decision` merged | C drafts · D verifies links | built (Wave 3d) | dispatch-proven (scratch: ADR PR opened from the merged decision PR) |
| 34 | Postmortem Drafter | `.github/workflows/postmortem-drafter.yml` | `incident` issue closes | C drafts · D verifies timestamps/ids | built (Wave 3d) | static-proven + validator observation: ran end-to-end; its anti-fabrication validator rejected the draft (bare clock times are not in its gathered ISO-timestamp set) and the action failed closed — contract question recorded, not a pass |
| 35 | Engineering Digest | `.github/workflows/engineering-digest.yml` | weekly | D gathers · C narrates (no invented numbers) | built (Wave 3d) | dispatch-proven (scratch: digest issue filed) |

## Review-bot composites (five-bot hierarchy: Muse > Claude > DeepSeek > Qwen > OpenRouter)

Supporting composites for entry 1's fallback bots (`docs/three-bot-review.md`);
not programme-design entries, so unnumbered. The review template inlines the
same logic; org workflows that check out `./.org-ci` use these, as they use
`install-muse-cli`/`muse-auth` today.

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| — | Install Qwen CLI | `actions/install-qwen-cli/action.yml` | composite step (org workflows / template inline) | D only | built | static-proven (YAML parse only; npm pin `0.28.6`, no runtime claim) |
| — | Install Omp CLI | `actions/install-omp-cli/action.yml` | composite step (org workflows / template inline) | D only | built | static-proven (YAML parse only; installer has no version pin — optional expected-version check fails closed on mismatch) |
| — | Qwen auth (soft-fail) | `actions/qwen-auth/action.yml` | composite step (org workflows / template inline) | D only | built | static-proven (YAML parse only; empty secret is a no-op note so Muse-only runs never break, malformed bundles fail closed) |
| — | Provider select (exhaustion-only, `provider_order`, five providers) | `actions/provider-select/action.yml` | composite step (review template) | C probes · D selects | built | unit-proven by `provider-select-tests.yml` (61 tests) |
| — | Setup Core (gsd-pstack) | `actions/setup-core/action.yml` | composite step (org workflows) | D only | built | static-proven; first run is in the ship packet |

---

*Maintained by the .github Upgrade Programme (Linear P-SPE-15).
Proof levels recorded 2026-12-08 by the Wave 5 completeness pass
(scratch surface: `swcstudiospace/catalogue-scratch`; per-entry
dispositions and the closing three-way audit are in the programme
RUNLOG). Entries whose proof is qualified say so in their cell —
nothing in this table overstates a run.*
