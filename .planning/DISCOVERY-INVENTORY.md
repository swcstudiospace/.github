# Discovery inventory (Ultrathink n1 / SPE-48827) — evidence only

Method note: gathered 2026-12-14 in a realm sandbox (no git/gh/python;
read-only shell, node available). Rows needing `gh` are **UNVERIFIED**
here with exact host commands — never treat sandbox absence as proof.
Status vocabulary: FOUND / MISSING / UNVERIFIED.

| Area | Evidence source | Status | Detail |
| --- | --- | --- | --- |
| Identity | `.git/config`, `.git/HEAD` | FOUND | `swcstudiospace/.github`, branch `main`, local HEAD `b4768e65…` at discovery |
| Planning | `.planning/` list; `.gsd/_dispatch/selections.jsonl`; `.git/logs/HEAD` | FOUND | No `.planning/` pre-existed. Programme = Linear P-SPE-15, Ultrathink 1cac07fa Waves 1–7; Waves 3–4 merged (PRs #42/#48, SPE-47672…47679). Expansion was **not** a pre-existing GSD phase — now programmed as `.gsd/expansion-*` |
| Workflows | `.github/workflows/` list (38 files) | FOUND | 35 catalogue entries (mostly reusable `workflow_call`) + `validate.yml` + `provider-select-tests.yml` + review caller |
| Actions | `actions/` (8), `.github/actions/provider-select` | FOUND | Composites incl. `provider-select` (duplicated, byte-sync guarded), qwen/omp install + auth |
| Templates | `workflow-templates/` (3 pre-existing) | FOUND | Callers pin via `REPLACE-WITH-ORG-CI-RELEASE-SHA` placeholder (pin-guard exempt there only) |
| Guards | `tools/policy-checks/*.py`, `.github/workflows/validate.yml` | FOUND | SHA-pin, provider-select sync, workflow hardening (+unittests) — python runs in CI, not sandbox |
| Pinning | guard source + workflow greps | FOUND | Settled q3: full-SHA pins; mutable refs fail. Checkout pin `3d3c42e5…` (# v7.0.1), setup-python `6d4fd22b…`, upload-artifact `cf430e03…` |
| Review (existing) | `workflow-templates/muse-review.yml`, `docs/three-bot-review.md`, `docs/catalogue.md:1` | FOUND | ADR-0021 per-repo caller; driver in ultrathink at pinned `REVIEWER_REF`; job-scoped write grants; timeout 120; fork guard; verdict→auto-merge only at genuine 5/5 + green CI |
| 3-bot wiring | template env + `actions/provider-select/README.md` | FOUND (inert) | Template installs Muse+Qwen+Omp, passes `ULTRATHINK_REVIEW_HIERARCHY` etc.; driver does not read it yet — static-proven only. Contract conflict any-error vs exhaustion-only → settled split (H2) |
| Review secrets (names only) | template driver step env | FOUND (names) | `MUSE_OAUTH_TOKEN`, `MUSE_BOT_APP_ID`, `MUSE_BOT_PRIVATE_KEY`, `QWEN_AUTH_JSON`, `OPENROUTER_API_KEY`, `SUBSTRATE_URL`, `SUBSTRATE_TOKEN`, `MUSE_PANEL_SECRET`. Presence/values UNVERIFIED — host: `gh secret list --org swcstudiospace` |
| Models (evidenced defaults) | `docs/three-bot-review.md` table | FOUND | Muse `muse-ember-1.0` pinned; Qwen `qwen4-max`; OpenRouter `meta/muse-ember-1.1:free` (var `ULTRATHINK_OPENROUTER_MODEL`). Budgets/opt-outs: **not recorded anywhere** (MISSING → U1 precondition record) |
| Detection | `.github/workflows/detection-*.yml`, `tools/detection-pipeline/`, catalogue #9–13 | FOUND | Six-stage gauntlet; locally proven 12-rule seed + VPS evaluator-proven; packs in `swcstudiospace/detections` (q1); in-CI proof pending detections visibility |
| Red Team | repo-wide grep `red.?team` → empty | MISSING → built | Greenfield; Phase 4 built passive fixture pack (U3) |
| Health files | glob CODE_OF_CONDUCT/SUPPORT/FUNDING/discussion | MISSING → built/specced | Present pre-build: CODEOWNERS, CONTRIBUTING, SECURITY, templates, labeler, release-drafter, dependabot (settled q4 implemented) |
| Quality commands (this repo) | `validate.yml`; dependabot header; root listing | FOUND + gap | Real: python guards + `unittest discover tools/policy-checks/tests`. No `package.json`/npm checks exist here (org `.github` AGENTS `npm test` does not apply to this repo's tree — recorded as not-applicable, not green) |
| Branch protection / required checks | — | UNVERIFIED | Host: `gh api repos/swcstudiospace/.github/branches/main/protection` + `gh api repos/swcstudiospace/.github/rules/branches/main`; compare check names to `validate.yml` job names + review verdict check |
| Settings baseline | `org-settings-baseline.json` `$comment` | FOUND (unadopted) | §14 decision 5 still owner-open; drift action report-only |
| Substrate note | harness brief (PR #49 findings F-7/F-8) | UNVERIFIED here | An open PR #49 with review findings exists per substrate; sandbox cannot read it. Host ship must check `gh pr list` and avoid colliding branches/files before pushing |

**n1 sub-issue mapping:** steps 1–6 + 8 satisfied by this table +
catalogue; step 7 (SPE-48839, `gh api` enforcement reads) host-pending
with commands above. See `.planning/graph-mapping.md`.
