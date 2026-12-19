# .github — the swcstudiospace CI/CD home

This repository is the organisation's CI/CD home: it **distributes** the org's
workflow templates, reusable workflows and composite actions, hosts the
**Code Actions** platform (bot-agnostic: Muse is the default bot), and carries the organisation profile
([`profile/README.md`](profile/README.md) — the USSR Toolkit's long-form home).
It does not execute project pipelines itself — each repository runs its own
workflows.

Licensed under **AGPL-3.0** (see [`LICENSE`](LICENSE)) — the same license as the
org's core stack (ultrathink, substrate, swarm, realm, OmpOS).

## Code Actions

Code Actions is the org's automation platform: GitHub Actions workflows and
reusable building blocks that put a model inside the pipeline under strict
deterministic control. Muse is the default bot. The models behind it form an
ordered tier list (`provider-select`: Muse > Claude > DeepSeek > Qwen > OpenRouter),
and any agent or bot that runs Core can use the same gates.

**The laws every action inherits:**

- **Muse proposes, deterministic steps dispose.** The model reviews, drafts,
  classifies and writes; plain code validates, tests, gates and merges.
- **Mutations land as PRs.** Nothing writes to a protected branch directly.
- **Merge discipline:** a PR merges only at a **genuine 5/5 review score with
  all CI green** — or at an explicit human gate where the catalogue says so.
- **The actor is a named bot identity** (default: the Muse Bot, `muse-code-review[bot]`, GitHub App
  "Muse Code Review"), never a personal token.
- **Adoption follows activity:** a repo gains a caller when work starts there,
  not by blanket rollout.

### Architecture and components

[docs/architecture.md](docs/architecture.md) lays out the layers in design order
(Agent/Bot → Layer → Models → User). [docs/core-gsd-pstack.md](docs/core-gsd-pstack.md)
covers Core (GSD-Core + pstack), run through `/gsd-poteto` and the python
subcommands. Each component has its own page: [Ultrathink](docs/component-ultrathink.md),
[Substrate](docs/component-substrate.md), [Swarm](docs/component-swarm.md),
[Realm](docs/component-realm.md). Core's parts have pages too: [GSD-Core](docs/component-gsd-core.md), [pstack](docs/component-pstack.md), [python layer](docs/component-python-layer.md).

## The two lanes

| Lane | Engine | Shape |
| --- | --- | --- |
| **Spark lane** (GitHub Actions) | Muse Spark 1.3 Contributor via the Muse CLI | The review/fix loop, triage, and the catalogue's scheduled/event actions. Fast, cheap, always on. Dead-ends escalate — they never silently fail. |
| **Session lane** (Muse sessions) | Muse sessions on the VPS (Wonder-class work) | Escalation triggers (a fix loop that cannot converge, workflow-file PRs, authorised summons) emit **work orders** — Substrate's queue first, a labelled issue as fallback — drained event-driven by sessions. |

### The review gate (the platform's core)

Execution shape is **ADR-0021** (in `swcstudiospace/ultrathink`,
`docs/adr/0021-muse-review-rollout-per-repo-workflow-pinned-reviewer.md`):
every gated repository carries a per-repo caller workflow
([`workflow-templates/muse-review.yml`](workflow-templates/muse-review.yml)),
and the one reviewer implementation is imported from a second checkout of
`swcstudiospace/ultrathink` pinned at a 40-hex `REVIEWER_REF` — no reviewer
forks, no reusable-workflow reimplementation. The driver reviews, runs the fix
loop, posts the verdict as a check, and arms auto-merge only when the score is
a genuine 5/5 **and** the PR's own CI is green on its own head.

**Where the gate runs (2026-12-08):** the review job executes on the estate's
own runners — `runs-on: [self-hosted, vps]` in the caller template — because
GitHub-hosted runners are budget-blocked on this account. The VPS runner
(`vps-1`, runner group `estate`) is primary: the gate must not depend on the
weakest machine in the estate. Hosted-runner labels remain in the catalogue's
reusable workflows, which migrate separately.

### The catalogue

The full catalogue (35 entries) is designed in `DESIGN.md` §§11–14 of the
Muse Code Actions programme record and built into this repo in waves
(Wave 3 of the .github Upgrade Programme, P-SPE-15). Status column is honest:
**live** = running today, **scaffold** = landed design-stage code (PR #5),
**designed** = specified, build wave pending.

**Platform (live)**

| Action | Trigger | Purpose | Status |
| --- | --- | --- | --- |
| Review | PR opened/updated, dispatch | Review → fix loop → verdict check → merge at genuine 5/5 + green CI | live |
| Triage | issue/PR opened | Classify, label from allowlist, dedupe, first response | scaffold |
| Bug-fix | `muse:fix` label / dispatch | Reproduce, fix on a branch, open a PR for the normal gate | designed |
| Feature-request | `muse:feature` label / dispatch | Ultrathink uplift → tracked issue graph; no code | designed |
| Dependabot-fix | failing Dependabot PR | Minimal compatibility fix so the bump can go green | designed |
| Docs / Changelog | `muse:docs` label / release prep | Changelog drafts + docs invalidated by a change, as a PR | designed |
| Work-Order Emission + Drainer | escalation triggers / summons | Spark-lane dead-ends become session-lane work orders, drained event-driven | live |
| Summons Router | `@muse` mention / `muse: wonder` label | Authorised humans summon the session lane | live |

**Security** — Detection Author · Detection Pipeline · Detection Deploy &
Promote · Detection Tune · Intel Intake (the Detection-as-Code family, §12) ·
SAST Finding Triage · Secret-Leak Response · Container & IaC Scan Triage ·
Advisory Impact Analysis · Supply-Chain Pin Audit. *All designed; the
detections foundation is Wave 4.*

**Compliance & policy** — Policy-as-Code Check · Licence Compliance ·
Settings & Branch-Protection Drift · Version-Law Enforcement. *Designed.*

**Release** — Release Notes Composer · Release Gatekeeper · Provenance
Verify. *Designed.*

**Quality** — Flaky-Test Quarantine · Coverage-Delta Review ·
Performance-Regression Watch · Test-Gap Hunter. *Designed.*

**Operations** — CI First Responder · Runner & Queue Health · Cost & Usage
Anomaly. *Designed.*

**Knowledge** — ADR Drafter · Postmortem Drafter · Engineering Digest.
*Designed.*

**Scaffold on main today (PR #5, design-stage, runtime unproven):** reusable
workflows `ci-standard`, `security-standard`, `muse-triage` and the caller
templates that wrap them, plus composite actions `muse-auth`,
`install-muse-cli`, `setup-node-pinned`, `setup-bun-pinned`. Each is audited
against the catalogue design in Wave 3 before it is built on.

### Adopting in your repo

1. Add the caller from [`workflow-templates/`](workflow-templates/) (GitHub
   also offers these when you create a workflow in any org repo).
2. Enrol the repo's auth profile (org secret `MUSE_AUTH_JSON`) and, for the
   Bot identity, the org App secrets — the enrolment shape is ADR-0021's.
3. The gate starts on your next PR. Review-only first is a supported posture;
   merge mode is per-repo.

> **License note for adopters:** this repository is licensed under AGPL-3.0.
> Copying a caller workflow template from `workflow-templates/` into your own
> repository does not relicense your repository or your code — the caller file
> in your repo is a configuration that invokes the org's review machinery, and
> this repo's license governs this repo's own content. If you fork and modify
> the reusable workflows or composite actions themselves, AGPL-3.0 applies to
> those derivatives as it would to any AGPL work.

### Detection-as-Code

Detections live in their own repo — **`swcstudiospace/detections`** (private;
Wave 4 of the upgrade programme): Sigma rules, vendored SigmaHQ subset under
DRL 1.1 with attribution, a five-stage pipeline as CI, and a pySigma evaluator
on the VPS. Detection PRs are **human-merge-only** — the platform's one
deliberate exception to gate auto-merge. The four Detection actions above are
its automation surface.

### Red Team CI/CD

The estate red-teams its own pipeline: 8 inert adversarial fixtures
(pwn-request, injection, supply-chain, gate-abuse,
detection-evasion) must be caught by the guards they name —
`red-team.mjs` + `red-team.cases.json`. Rollout is enforcement in
the ship PR after first green proof (U4); criteria in
`docs/red-team.md`. Detection-as-Code contract:
`docs/detection-as-code.md`.

## Repository layout

| Path | What it is |
| --- | --- |
| `workflow-templates/` | Caller templates offered org-wide |
| `.github/workflows/` | Reusable workflows + org standards |
| `actions/` | Composite actions |
| `profile/` | The org profile (USSR Toolkit documentation) |
| `profile/diagrams/` | Diagram generator (`make_diagrams.mjs`) and the SVGs it writes |
| `docs/` | Architecture, Core and component documentation, catalogue, runbooks |
| `red-team.mjs`, `red-team.cases.json` | Red Team harness and its inert fixtures |
| `.planning/` | GSD-Core state: roadmap, phases, decisions |
| `.github/ISSUE_TEMPLATE/`, `pull_request_template.md` | Org-default community health files |

Programme record: Linear P-SPE-15 · `~/workspace/muse-code-actions/RUNLOG.md`.
