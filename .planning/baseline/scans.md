# Scans: zizmor and gitleaks (2026-12-16)

Evidence for gate P7 and for the Q10 decision. Run from the repository root at branch head 6f7b73b and the local commits after it. The scans are evidence, not gates: neither tool is in CI.

## Tools

| Tool | Version | Release archive sha256 | Command |
| --- | --- | --- | --- |
| zizmor | 1.33.1 | `3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43` (`zizmor-x86_64-unknown-linux-gnu.tar.gz`) | `zizmor --offline --format plain .github/workflows workflow-templates actions` |
| gitleaks | 8.30.1 | `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` (`gitleaks_8.30.1_linux_x64.tar.gz`) | `gitleaks dir . --redact` and `gitleaks git . --redact --log-opts=origin/main..HEAD` |

Limits: zizmor ran with `--offline`, so its online audits did not run. Both tools used their default configuration; no allowlist was added.

## Results

- gitleaks: 0 findings on the working tree and 0 across 32 commits (origin/main..HEAD).
- zizmor: exit 14. 174 findings: 91 suppressed, 73 with unsafe fixes. Active: 83 = 13 high, 8 medium, 59 low, 3 informational.

## Attribution (zizmor)

None of the 13 high and 8 medium findings is introduced by this branch. Each sits in code already on `main`.

| Severity | Rule | Count | Locations |
| --- | --- | --- | --- |
| high | template-injection | 11 | `ci-standard.yml` 6, `muse-triage.yml` 3, `security-standard.yml` 2 |
| high | github-env | 2 | `actions/install-muse-cli/action.yml:25`, `actions/install-omp-cli/action.yml:35` |
| medium | artipacked | 8 | `security-standard.yml` 3, `validate.yml` 1, `provider-select-tests.yml` 1, `muse-review.yml` 1, `muse-review-reusable.yml` 1, `ci-standard.yml` 1 |

Five of the flagged files are byte-identical to `main`: `ci-standard.yml`, `muse-triage.yml`, `security-standard.yml`, `actions/install-muse-cli/action.yml`, `actions/install-omp-cli/action.yml`. `validate.yml` and `provider-select-tests.yml` differ from `main` only by their `concurrency:` blocks; their flagged checkouts exist on `main` (`validate.yml:37`, `provider-select-tests.yml:27`).

## Q10 evidence

- Making zizmor a required check today would fail on the 13 high findings above. Run it report-only first, which is the Q10 default.
- gitleaks is clean, so it can run blocking without a fix first.

## Manual review notes (2026-12-16)

- `actions/provider-select/select_provider.py`, admin gate `check_admin` (lines 113 to 143): no caller-controlled value reaches the decision. The actor and repository regexes are fullmatch-anchored and run before `gh api`. `gh` runs from an argv list. Only `admin` passes. No bypass found.
- Low, hardening: `probe()` (line 89) runs `subprocess.run(exe, shell=True)` where `exe` comes from the `MUSE_USAGE_COMMAND` environment variable (default `muse usage`). The composite has no input for it, so only the calling job's environment can set it. Not exploitable as written. Replace with an argv list if the variable must stay.
- `actions/setup-core/action.yml`: allowlisted repository, 40-hex ref, path fixed to `.org-core`, outputs written only after validation, pinned checkout with `persist-credentials: false`. No finding. The composite runs Core's python at the pinned ref by design; that is the trust boundary.
- The two security subagents did not yield. Their results were checked by the orchestrator against the source lines above.

## Update 2026-12-19 (code-quality pass)

Same command and zizmor 1.33.1, run on the branch `chore/code-quality-hardening` before and after the edits.

| | Active findings | High | Medium | Low | Informational |
| --- | --- | --- | --- | --- | --- |
| Before (main 06088d1) | 83 | 13 | 8 | 59 | 3 |
| After | 64 | 0 | 2 | 59 | 3 |

- template-injection (11 high): `muse-triage.yml` now passes `label-allowlist` and `route-map` through `env` and reads the allowlist with `json.loads(os.environ[...])`; `ci-standard.yml` and `security-standard.yml` pass `runtime` through `env`. The caller-supplied `*-command` inputs run caller code in the caller's runner by design; each carries `# zizmor: ignore[template-injection]` and a one-line reason.
- github-env (2 high): `actions/install-muse-cli` and `actions/install-omp-cli` write only a fixed directory to `GITHUB_PATH`; ignored with a reason.
- artipacked: six read-only checkouts now set `persist-credentials: false` (`ci-standard.yml`, `security-standard.yml` x3, `validate.yml`, `provider-select-tests.yml`). The remaining medium findings are the two Muse review checkouts (`muse-review.yml`, `muse-review-reusable.yml`); those jobs push fixes, so changing them needs a run that proves the push path.
- Not changed, by owner decision: the unpinned `omp.sh` installer stays a documented open risk (H-E). Composite per-action tests stay out of scope (H-C).
- zizmor and gitleaks now run report-only on PRs (`security-scan-report.yml`, PR #52); the "neither tool is in CI" line above is stale.
