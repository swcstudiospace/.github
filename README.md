# .github
Software Engineering Firm - Our mission is to makes Australian Enterprises great again, 1 Kube Cluster at a time

## CI/CD home

This repository is the organisation's CI/CD home: it **distributes** the
org's workflow templates and shared Actions configuration. It does not
execute project pipelines itself — each repository runs its own workflows.

### Muse Review (the org review gate)

Execution shape is **ADR-0021** (in `swcstudiospace/ultrathink`,
`docs/adr/0021-muse-review-rollout-per-repo-workflow-pinned-reviewer.md`):
every gated repository carries a per-repo caller workflow, and the one
reviewer implementation is imported from a second checkout of
`swcstudiospace/ultrathink` pinned at a 40-hex `REVIEWER_REF` — no reviewer
forks, no reusable-workflow reimplementation (REQ-MR-01 parity).

- Template: [`workflow-templates/muse-review.yml`](workflow-templates/muse-review.yml)
  (also offered by GitHub when creating a workflow in any org repository).
- Installed in: ultrathink (reference), substrate, swarm, realm, OmpOS
  (Wave 3 rollout, SPE-46091).
- The earlier org reusable workflow (`muse-review-reusable.yml`) was
  **retired on 2026-12-08**: it implemented the mechanism ADR-0021 rejected,
  and a code search showed no live caller (its only caller was a template
  in ultrathink that has been replaced by the ADR-0021 caller).
