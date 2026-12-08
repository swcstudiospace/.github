# Contributing to the org .github repo

This repo is the org's CI/CD home. Changes here can affect every repository in
the organisation, so the bar is deliberately high.

- **Everything lands as a PR.** No direct pushes to `main`.
- **Licence, README and profile PRs are owner-reviewed** — they are presented,
  never auto-merged.
- **Catalogue plumbing** merges through the Muse Review gate: a genuine 5/5
  score plus all-green CI, nothing less. Never weaken a check, a test or the
  rubric to get a PR through (PD-3).
- **Template-touching changes ship solo** (one template per PR) and re-verify
  the installed callers' md5 after merge.
- **Workflow YAML must be actionlint-clean**; the only tolerated findings are
  the `job.workflow_*` false-positive class documented in
  `.github/actionlint.yaml`.
- **Receipts:** every claim in a PR description (a test result, a proof, a
  state) cites the command and exit code that produced it (PD-1).
- **No secrets in any artefact** (PD-4) — reference credentials by env-var
  name or file path only.
