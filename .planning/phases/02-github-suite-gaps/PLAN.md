# Phase 02 — Full .github suite gaps

Context: org-default health files present today: CODEOWNERS,
CONTRIBUTING, SECURITY, PR template, issue templates, labeler,
release-drafter, dependabot (settled q4, already implemented).
Missing: CODE_OF_CONDUCT, SUPPORT, discussion templates. New platform
surfaces (Red Team, Detection Pipeline) have no caller templates.

## Tasks

1. `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1, short form;
   enforcement routed via the channel in `SECURITY.md` — no invented
   contact addresses) and `SUPPORT.md` (discussions vs issues vs
   security routing).
2. Discussion template bodies (`ideas.yml`, `q-and-a.yml`) specced in
   `docs/github-suite-gaps.md` — the build sandbox cannot create
   `.github/DISCUSSION_TEMPLATE/`; handoff step creates them verbatim.
3. Caller templates: `workflow-templates/red-team.yml`,
   `workflow-templates/detection-pipeline.yml` (+ `properties.json`
   each), following the `ci-standard.yml` placeholder-pin pattern.

## Acceptance

- Health files render as org defaults; no fabricated contacts/handles.
- FUNDING.yml deliberately absent (no verified funding handles).
- Templates: placeholder ref only inside `workflow-templates/`
  (pin-guard exempt there by design); structural YAML check passes.

Verify: `node red-team.mjs --check-yaml workflow-templates/*.yml`.
Proof: static.
