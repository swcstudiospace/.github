# Wave 0 gate baseline

Recorded 2026-12-16T13:37Z on PR #51 head a0b86f2 (branch feat/core-diagrams-docs-actions, base main b9df53d).
Every row is an observed result from this run. "NOT RUN" means the gate did not execute, not that it passed.

| Gate | Command | Result |
| --- | --- | --- |
| Unit: provider-select (actions copy) | python3 -m unittest discover -s actions/provider-select/tests | 51 tests, OK |
| Unit: provider-select (.github copy) | python3 -m unittest discover -s .github/actions/provider-select/tests | 51 tests, OK |
| Unit: setup-core | python3 -m unittest discover -s actions/setup-core/tests | 7 tests, OK |
| Unit: policy checks | python3 -m unittest discover -s tools/policy-checks/tests | 6 tests, OK |
| Copy sync | tools/policy-checks/check_provider_select_sync.py | 23 files byte-identical |
| SHA pins | tools/policy-checks/check_action_pins.py | 54 files: all uses pinned, local, or placeholder (6 REPLACE-WITH-ORG-CI-RELEASE-SHA placeholders, 59 local refs) |
| Workflow hardening | tools/policy-checks/check_workflow_hardening.py | 39 workflows OK |
| Red Team enforce | node red-team.mjs --mode enforce | 8/8 caught, exit 0 |
| Red Team structure | node red-team.mjs --check-yaml on workflows and templates | 0 failing files |
| actionlint | actionlint on validate, red-team, muse-review | 2 findings, both the known false positive for job.workflow_repository and job.workflow_sha (.github/actionlint.yaml); 0 other |
| yamllint | yamllint, default config (no repo config exists) | validate 6, red-team 3, muse-review 30 errors; identical counts on main, all line-length: pre-existing, not introduced |
| zizmor | zizmor | NOT RUN: not installed; pip install failed in this sandbox |
| gitleaks | gitleaks detect | NOT RUN: not installed |
| Secret pattern scan | grep for token prefixes and private-key headers over tracked docs, actions, workflows | no matches (a pattern scan, not gitleaks) |
| Internal host scan | grep for private IP ranges and .internal or .local hosts over docs and actions | no matches |
| Docs links | relative links in docs, READMEs, actions, diagrams | 53 checked, 0 broken (28 more in the new pages); this repo has no docs site generator, so the link check is the docs gate |
| Diagram generator | node profile/diagrams/make_diagrams.mjs, run twice | 12 SVGs, byte-identical on rerun |
| SVG structure | XML parse; title and desc present | 12 of 12 |
| Diagram render | headless Chrome to PNG, visual review of all 12 | 12 of 12 reviewed; 3 defects fixed (GSD-Core lane order, invented GSPL expansion removed, HTTP class text corrected); no automated pixel check exists |
| Captions and fallbacks | each docs image followed by a caption and a text description | 20 of 20 |
| Branch protection, main | gh api repos/swcstudiospace/.github/branches/main/protection | HTTP 404: Branch not protected |
| Rulesets, repo | gh api repos/swcstudiospace/.github/rulesets | none returned |
| Main, after PR #50 merge | gh run list --branch main | Validate: completed/success @b9df53d;pip in /tools/detection-pipeline for yamllint - Update #1786687354: completed/success @b4768e6;github_actions in / for actions/setup-dotnet, actions/setup-node, github/codeql-action/init, github/codeql-action/analyze - Update #1786687353: completed/success @b4768e6;github_actions in /. - Update #1786687266: completed/success @b4768e6;pip in /tools/detection-pipeline - Update #1786687269: completed/success @b4768e6;Provider-select tests: completed/success @b4768e6; |
| PR #51 checks | gh pr checks 51 | Ultrathink Muse Review: fail;Policy checks (pins + provider-select sync + workflow hardening): pass;Red Team: pass;test: pass; |
| Muse Review, PR #51 | verdict comment | none posted. 9 bot commits since 17ed859; each push cancelled the previous review run. Run 49806909125 cancelled by the orchestrator to stop the loop. Escalated: see HITL-LOG. |

## Re-run after the owner's concurrency decision (2026-12-16)

- provider-select unit tests: 54 per copy, OK. setup-core: 7, OK. Policy checks: 6, OK.
- Copy sync: 23 files identical. SHA pins: 54 files OK. Workflow hardening: 39 workflows OK.
- Red Team enforce: 8/8. --check-yaml over workflows and templates: 0 failing.
- actionlint on the three changed workflows: no findings other than the known workflow_repository and workflow_sha false positives.
- Muse Review: no verdict. Runs cancelled by the orchestrator to stop the fix loop: 49809844701, 49810480198, 49811519604, 49811969029. The PR is on hold (HITL-LOG).

## Update 2026-12-16 (setup-core correction)

- setup-core allowlist corrected from swcstudiospace/core (no omp-plugin tree) to swcstudiospace/gsd-pstack. The four entry points (registry/tools.json, scripts/runner.py, memory_bridge.py, ralph_milestone.py) exist there.
- Gates on the final head: provider-select 54 and 54 OK; setup-core 7 OK; policy checks 6 OK; copy sync 23 files; SHA pins 54 files; workflow hardening 39 workflows; Red Team enforce 8/8; check-yaml 0 failing.

## Update 2026-12-16 (poteto pass 5)

- zizmor 1.33.1: RUN (was NOT RUN). 83 active findings, all on code already on `main`. See `scans.md`.
- gitleaks 8.30.1: RUN (was NOT RUN). 0 findings on the working tree and across 32 commits.
- Toolkit generator checks (fit, margin, overlap, XML) are present in `profile/diagrams/make_diagrams.mjs` and `svg_kit.mjs`.
- No code changed in this pass; the docs and planning files changed. The gates recorded above at 6f7b73b still describe the code.

## Verification after H-A and H-B (2026-12-16)

Run on this branch after the edits, before commit:

- Workflow hardening: OK, 39 workflows (`check_workflow_hardening.py`).
- SHA pins: OK, 54 files (`check_action_pins.py`).
- Provider-select copies: identical (`check_provider_select_sync.py`).
- Policy unit tests: OK (`tools/policy-checks/tests`).
- Red Team YAML check: 0 non-OK lines across `.github/workflows` and `workflow-templates`.
- actionlint on changed files: only the two known false positives (`workflow_repository` and `workflow_sha`, `muse-review-reusable.yml` lines 117 and 118). They exist on `main`.
- YAML parse: the seven changed files parse; concurrency values are as intended.

## Review fixes F-1 to F-4 (2026-12-16)

- provider-select: 56 tests per copy (two new). Both copies identical (`check_provider_select_sync.py`).
- F-1: the job summary and the `selected` stdout line flatten newlines to spaces; `::error::` and `::notice::` lines keep workflow-command escaping.
- F-2: the force_provider error lists providers as `muse, qwen, openrouter`.
- F-3: actor logins follow GitHub rules: single hyphens only, at most 39 characters. Checked on 12 sample logins.
- F-4: `.github/workflows/red-team.yml` (workflow_call) groups on `run_id` for non-PR events.
- Checks after the edits: hardening OK, pins OK, Red Team check-yaml OK, actionlint (known false positives only), Red Team enforce 8/8.

## Verification after the group fix (2026-12-16)

- Concurrency groups: seven workflows and templates now key non-PR runs on `run_id` (PR runs keep the PR number and cancel superseded runs).
- Hardening OK, SHA pins OK, Red Team YAML check 0 non-OK lines, actionlint clean (no errors or warnings).
