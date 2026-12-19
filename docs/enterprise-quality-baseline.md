# Enterprise quality baseline — org code-quality & CI/CD patterns

The single standard every `swcstudiospace` repository inherits from
this org `.github` home. Each rule names the deterministic guard or
reusable that enforces it — a rule without an enforcer is a wish.
Adoption follows activity: a repo gains a caller when work starts
there, and meets this baseline on its next gated PR.

## Merge law (no exceptions)

- Genuine **5/5 review score + all CI green** on the PR's own head,
  actor `muse-code-review[bot]`. No admin bypass, no direct pushes
  to protected branches, no gate weakened to reach green.
- Detection PRs are human-merge-only (the one deliberate exception).
- Dependabot PRs ride the same gate; Dependabot never auto-merges
  (settled q4; Red Team case `gate-01` attacks any bypass).

## Workflow hardening (enforced by `tools/policy-checks/` + `validate.yml`)

| Pattern | Enforcer |
| --- | --- |
| Every third-party `uses:` pinned to a full 40-hex SHA (placeholder ref allowed only inside `workflow-templates/`) | `check_action_pins.py` |
| Read-only top-level `permissions:`; write grants job-scoped only | `check_workflow_hardening.py` |
| Per-job `timeout-minutes:` caps; no `write-all`; no `pull_request_target` with PR-head checkout | hardening guard + Red Team `pwn-01`, `inj-02` |
| Same-repo fork guard on repo-local policy/review jobs | hardening convention (validate/red-team/muse-review callers) |
| Untrusted event text via `env:`, never interpolated into `run:` | review gate + Red Team `inj-01` |
| Secrets never leave the runner via `run:` steps | secret scan + Red Team `pwn-02` |
| Cache keys bound to `hashFiles(...)`; no prefix-only `restore-keys` | review gate + Red Team `sup-02` |
| `persist-credentials: false` on PR-head / corpus checkouts | template law (muse-review, detection-pipeline) |
| YAML validity + lint | actionlint config `.github/actionlint.yaml`; structural check `red-team.mjs --check-yaml` |

## Code quality spine (per-repo, via org reusables)

- **CI:** `ci-standard` reusable — lint → typecheck → test → build,
  project commands passed explicitly; empty = skipped, never assumed.
  Test command is required: a spine without tests does not adopt.
- **Security:** `security-standard` reusable — dependency audit,
  gitleaks secret scan (org-pinned, sha256-verified), CodeQL
  (`.github/codeql-config.yml`). Security gates fail closed on
  confirmed high severity.
- **Review:** `muse-review` caller per repo (ADR-0021, pinned
  `REVIEWER_REF`). Five-bot order **Muse → Claude → DeepSeek → Qwen → OpenRouter**,
  ordered fallback (one bot serves a run, sticky): merge-gate lane
  advances on usage-exhaustion only; advisory lanes fall through on
  any error (`docs/three-bot-activation.md`).
- **Dependencies:** Dependabot grouped minor/patch, majors
  individual, never auto-merged (`.github/dependabot.yml`).
- **Detection-as-Code:** six-stage gauntlet in `detection-pipeline`;
  fixture-first (quality 3 = tested both directions), pack-hash
  identity, human merge (`docs/detection-as-code.md`).
- **Red Team CI/CD:** 8 inert attack fixtures / 5 classes prove the
  guards above still bite; report (L1) → enforce (L2) only on the
  evidence bars in `docs/red-team.md`.

## Repository health (org defaults from this repo)

`CODEOWNERS`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`,
`SECURITY.md`, `SUPPORT.md`, issue + discussion templates, PR
template, labeler, release-drafter, `profile/README.md`.
`FUNDING.yml` stays absent until funding handles are verified —
never invent contacts, handles, or badges.

## Proof vocabulary (claims law)

`live-proven` (real work) · `dispatch-proven` (scratch/dispatch run)
· `static-proven` (lint/schema only) · `inert` (wired, not yet read
by its consumer). Catalogue entries (`docs/catalogue.md`) must use
this vocabulary; a proof upgrade requires a run link, not a rewrite.
