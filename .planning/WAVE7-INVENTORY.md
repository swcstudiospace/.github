# Wave 7 inventory re-run (SPE-47690) and verification evidence (SPE-47691)

Re-run 2026-12-21 against `.github` main `026ac35` and `detections` main `6188ecb`.
Dispositions: VERIFIED = ran green in CI from evidence below; STATIC = pins + workflow-hardening + actionlint pass over the file in Validate (run 50706321256), no runtime evidence collected here; CONFIGURED = present, permissioned and pinned, runtime in caller repos.

## Workflows in this repo (39 files, 54 jobs)

| File | Triggers | Jobs | Disposition | Evidence / reason |
| --- | --- | --- | --- | --- |
| `.github/workflows/adr-drafter.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/advisory-impact-analysis.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/ci-first-responder.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/ci-standard.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/container-iac-scan-triage.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/cost-usage-anomaly.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/coverage-delta-review.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/detection-author.yml` | workflow_call | 2 | STATIC ONLY | reworked Run 9; first end-to-end run pending (SPE-52918) |
| `.github/workflows/detection-deploy.yml` | workflow_call | 3 | VERIFIED (deploy) / STATIC (promote) | deploy record green from detections (run 50706319140); promote-check soak path needs the installed publisher (G14) |
| `.github/workflows/detection-pipeline.yml` | workflow_call | 1 | VERIFIED via caller | exercised by detections Validate on main, run 50706319242 success (6188ecb) |
| `.github/workflows/detection-tune.yml` | workflow_call | 3 | STATIC ONLY | reworked Run 9; first end-to-end run pending (SPE-52918) |
| `.github/workflows/engineering-digest.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/flaky-test-quarantine.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/intel-intake.yml` | workflow_call | 3 | STATIC ONLY | reworked Run 9; first end-to-end run pending (SPE-52918) |
| `.github/workflows/licence-compliance.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/muse-bug-fix.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/muse-dependabot-fix.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/muse-docs-changelog.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/muse-feature-request.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/muse-review.yml` | pull_request,workflow_dispatch | 1 | VERIFIED (partial) | runs on this repo's PRs; Muse leg passed PR #69, quota-failed #67/#12 (G11) |
| `.github/workflows/muse-triage.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/performance-regression-watch.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/policy-as-code-check.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/postmortem-drafter.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/provenance-verify.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/provider-select-tests.yml` | pull_request,push | 1 | VERIFIED | own CI workflow; run 50706321284 success on b5641c8 |
| `.github/workflows/red-team.yml` | workflow_call,pull_request,schedule,workflow_dispatch | 1 | VERIFIED | catalogue enforced by validate red-team job (8/8) |
| `.github/workflows/release-gatekeeper.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/release-notes-composer.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/runner-queue-health.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/sast-finding-triage.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/secret-leak-response.yml` | workflow_call | 2 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/security-scan-report.yml` | pull_request,workflow_dispatch | 2 | VERIFIED (report jobs) | report-only gitleaks/zizmor jobs pass here; triage model steps run in caller repos |
| `.github/workflows/security-standard.yml` | workflow_call | 3 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/settings-drift.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/supply-chain-pin-audit.yml` | workflow_call | 2 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/test-gap-hunter.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |
| `.github/workflows/validate.yml` | pull_request,push | 4 | VERIFIED | runs here on every PR/push; Validate runs 50706321256 (b5641c8) and 50707499947 (026ac35) success |
| `.github/workflows/version-law-enforcement.yml` | workflow_call | 1 | CONFIGURED + STATIC | reusable called from adopter repos; pins/hardening/actionlint pass here, runtime evidence lives in callers (not collected) |

## Templates and composite actions

| Surface | Count | Disposition | Evidence / reason |
| --- | --- | --- | --- | --- |
| `workflow-templates/*.yml` (ci-standard, detection-pipeline, muse-review, muse-triage, red-team) | 5 | CONFIGURED + STATIC | scanned by pins/hardening/actionlint gates in Validate; runtime in adopting repos after sync |
| `actions/provider-select` | 1 | VERIFIED | 61 unit tests in its own CI workflow (run 50706321284) |
| `actions/setup-core` | 1 | VERIFIED | 7 unit tests inside Validate policy-checks job |
| `actions/{install-muse-cli,install-omp-cli,install-qwen-cli,muse-auth,qwen-auth,setup-bun-pinned,setup-node-pinned}` | 7 | CONFIGURED + STATIC | SHA-pinned installs/auth config scanned by guards; exercised when caller workflows run |

## Python tools

| Surface | Disposition | Evidence |
| --- | --- | --- |
| `tools/detection-pipeline/{pipeline,deadman,gh_issue,handoff,canary,soak_report}.py` | VERIFIED | 277 unit tests in Validate (pinned toolchain installed); ruff+mypy zero |
| `tools/detection-pipeline/producers/{inbox,journal_producer,actions_producer,webhook_receiver}.py` | VERIFIED (unit) / NOT INSTALLED | producer tests pass; VPS install owner-gated (G14) |
| `tools/policy-checks/{check_action_pins,check_workflow_hardening,actionlint_gate.sh}` | VERIFIED | guards run in Validate on every PR; 57 unit tests |
| `tools/quality/{requirements.in,requirements.txt}` + `pyproject.toml` | VERIFIED | Lint/types job in Validate (ruff check + mypy), hash-locked install |

## Detections corpus (companion repo)

| Surface | Count | Disposition | Evidence |
| --- | --- | --- | --- |
| Sigma rules `rules/*/*.yml` | 18 | VERIFIED | detections Validate (stages 1-6 incl. sigma check --fail-on-issues, fixture replay both directions, sweep, compile) run 50706319242 success on 6188ecb |
| JSON packs `packs/*/*.json` | 21 | VERIFIED | pack-validate + pack fixture run, run 50706318841 success on 6188ecb; shadow-bound only |

## Verification evidence (SPE-47691)

| Check | Run | Result |
| --- | --- | --- |
| Validate (pins, hardening, all test suites, actionlint 1.7.12 gate) | 50706321256 on b5641c8; 50707499947 on 026ac35 | success |
| Lint and types (ruff + mypy, hash-locked) | same Validate runs | success, zero findings |
| Red Team catalogue | same Validate runs | 8/8 caught |
| Provider-select tests | 50706321284 | success |
| Detections Validate + pack-validate + Deploy | 50706319242 / 50706318841 / 50706319140 on 6188ecb | success |
| Muse Review | PR #69 pass; PR #67/#12 fail (quota) | NOT a verification leg this pass (G10/G11) |

## Excluded with reason (not verified here)

- Model-step reusables' runtime behaviour: needs a Muse credential end-to-end run (SPE-52918) — static verification only until then.
- Adopter-repo runtime of synced templates/callers: evidence would come from each adopter's CI, not collected in this inventory.
- Production detection effect: VPS installs pending (G14); every binding remains shadow, so no production detection claim is made.
- Notion tracker mirror: workspace payment failed (restricted_resource), cannot be read or written from here.
