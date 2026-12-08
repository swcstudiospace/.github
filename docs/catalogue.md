# The Muse Code Actions catalogue — full record

The org's Actions estate, all 35 entries from the programme design
(DESIGN.md §§4, 7, 11–14; summary in the programme's `CATALOGUE-V2.md`).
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
| 1 | Review | per-repo caller from `workflow-templates/muse-review.yml` (ADR-0021) | PR opened/updated, dispatch | C reviews/fixes · D gates/merges | live | live-proven (org-wide gate; in this repo: PRs #14/#15) |
| 2 | Triage | `.github/workflows/muse-triage.yml` + template | issue/PR opened | C proposes · D applies | scaffold | static-proven |
| 3 | Bug-fix | `.github/workflows/muse-bug-fix.yml` | `muse:fix` label / dispatch | C implements · D tests · gate merges | built (Wave 3d) | recorded at landing |
| 4 | Feature-request | `.github/workflows/muse-feature-request.yml` | `muse:feature` label / dispatch | C uplifts · H confirms scope | built (Wave 3d) | recorded at landing |
| 5 | Dependabot-fix | `.github/workflows/muse-dependabot-fix.yml` | failing Dependabot PR | C fixes · D re-runs checks | built (Wave 3d) | recorded at landing |
| 6 | Docs / Changelog | `.github/workflows/muse-docs-changelog.yml` | `muse:docs` label / release prep | C drafts · D verifies scope | built (Wave 3d) | recorded at landing |
| 7 | Work-Order Emission + Drainer | ultrathink driver markers + review host + Substrate queue (§7) | escalation triggers / summons | D transports · session lane works | live | live-proven (substrate PR #295 + host emission landing) |
| 8 | Summons Router | review host label path (§7.2d) | `@muse` mention / `muse: wonder` label | D routes · H authorises by role | live | live-proven for the label path; the `@muse` comment summons awaits an App event subscription (recorded limitation) |

## Security

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 9 | Detection Author | Wave 5 — wired against `swcstudiospace/detections` | intel JSON drop / dispatch / label in `detections` | C drafts · D validates/tests · H merges | designed | — (Wave 5) |
| 10 | Detection Pipeline | `.github/workflows/detection-pipeline.yml` + `tools/detection-pipeline/` | PR in `detections` | D only | built (Wave 3a) | recorded at landing |
| 11 | Detection Deploy & Promote | Wave 5 — `detections` deploy/drift callers | merge to `detections` main; shadow-soak expiry | D only | designed | — (Wave 5) |
| 12 | Detection Tune | Wave 5 | weekly + alert verdicts | C clusters/drafts · D re-proves · H merges | designed | — (Wave 5) |
| 13 | Intel Intake | Wave 5 | schedule / dispatch | D fetches/dedupes · C maps/summarises | designed | — (Wave 5) |
| 14 | SAST Finding Triage | `.github/workflows/sast-finding-triage.yml` | CodeQL/Semgrep results | C assesses · D re-scan is the verdict | built (Wave 3b) | recorded at landing |
| 15 | Secret-Leak Response | `.github/workflows/secret-leak-response.yml` | gitleaks hit / secret-scanning alert | D files · C drafts · H/session executes | built (Wave 3b) | recorded at landing |
| 16 | Container & IaC Scan Triage | `.github/workflows/container-iac-scan-triage.yml` | Trivy/Checkov results | C assesses · D re-scan is the verdict | built (Wave 3b) | recorded at landing |
| 17 | Advisory Impact Analysis | `.github/workflows/advisory-impact-analysis.yml` | new advisory / audit failure | C analyses · D verifies | built (Wave 3b) | recorded at landing |
| 18 | Supply-Chain Pin Audit | `.github/workflows/supply-chain-pin-audit.yml` | monthly + workflow-file PRs | D only | built (Wave 3a) | recorded at landing |

## Compliance & policy

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 19 | Policy-as-Code Check | `.github/workflows/policy-as-code-check.yml` | PRs touching workflows/config/policy | D decides · C explains | built (Wave 3a) | recorded at landing |
| 20 | Licence Compliance | `.github/workflows/licence-compliance.yml` | dependency changes + monthly | D scans · C drafts options · H decides | built (Wave 3b) | recorded at landing |
| 21 | Settings & Branch-Protection Drift | `.github/workflows/settings-drift.yml` + `org-settings-baseline.json` | weekly | D only (report-only) | built (Wave 3a) | recorded at landing |
| 22 | Version-Law Enforcement | `.github/workflows/version-law-enforcement.yml` | PRs in versioned repos | D only | built (Wave 3b) | recorded at landing |

The settings baseline (`org-settings-baseline.json`) is **proposed, not
adopted** — §14 decision 5 is the owner's. Until he adopts it, the drift
action is report-only and its issues cite the baseline as a proposal.

## Release

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 23 | Release Notes Composer | `.github/workflows/release-notes-composer.yml` | release prep / tag | C drafts · D verifies citations | built (Wave 3c) | recorded at landing |
| 24 | Release Gatekeeper | `.github/workflows/release-gatekeeper.yml` | release PR / tag | D checks · C summarises · H releases | built (Wave 3c) | recorded at landing |
| 25 | Provenance Verify | `.github/workflows/provenance-verify.yml` | release artefacts published | D only | built (Wave 3c) | recorded at landing |

## Quality

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 26 | Flaky-Test Quarantine | `.github/workflows/flaky-test-quarantine.yml` | weekly CI-history analysis | D measures · C writes rationale | built (Wave 3c) | recorded at landing |
| 27 | Coverage-Delta Review | `.github/workflows/coverage-delta-review.yml` | PRs in coverage repos | D measures · C judges/drafts | built (Wave 3c) | recorded at landing |
| 28 | Performance-Regression Watch | `.github/workflows/performance-regression-watch.yml` | benchmark jobs on main | D measures · C assesses | built (Wave 3c) | recorded at landing |
| 29 | Test-Gap Hunter | `.github/workflows/test-gap-hunter.yml` | large/risky merges, weekly | C drafts · D runs · gate scores | built (Wave 3c) | recorded at landing |

## Operations

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 30 | CI First Responder | `.github/workflows/ci-first-responder.yml` | `workflow_run` failure | C classifies · D re-runs/records | built (Wave 3b) | recorded at landing |
| 31 | Runner & Queue Health | `.github/workflows/runner-queue-health.yml` | hourly | D only | built (Wave 3a) | recorded at landing |
| 32 | Cost & Usage Anomaly | `.github/workflows/cost-usage-anomaly.yml` | weekly | D gathers · C narrates | built (Wave 3d) | recorded at landing |

## Knowledge

| # | Action | Code | Trigger | Split | Status | Proof |
| --- | --- | --- | --- | --- | --- | --- |
| 33 | ADR Drafter | `.github/workflows/adr-drafter.yml` | PR labelled `decision` merged | C drafts · D verifies links | built (Wave 3d) | recorded at landing |
| 34 | Postmortem Drafter | `.github/workflows/postmortem-drafter.yml` | `incident` issue closes | C drafts · D verifies timestamps/ids | built (Wave 3d) | recorded at landing |
| 35 | Engineering Digest | `.github/workflows/engineering-digest.yml` | weekly | D gathers · C narrates (no invented numbers) | built (Wave 3d) | recorded at landing |

---

*Maintained by the .github Upgrade Programme (Linear P-SPE-15). The
Wave 5 completeness pass is the authority for the final per-entry
disposition (built / deferred-with-reason / dropped-with-reason); this
document is updated by that pass.*
