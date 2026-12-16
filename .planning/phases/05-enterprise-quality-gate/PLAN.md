# Phase 05 — Enterprise quality gate

Context: `validate.yml` is this repo's deterministic self-gate (pin
guard, provider-select sync, hardening guard + unit tests). The Red
Team pack joins it in L1 without changing existing jobs.

## Tasks

1. `validate.yml`: append `red-team-l1` job — same fork guard and
   pinned checkout, `node red-team.mjs --mode report` + structural
   check on new workflows/templates; report in job summary. Existing
   `policy-checks` job byte-identical.
2. `docs/catalogue.md`: entry **36 Red Team CI/CD** (status built,
   proof static-proven + runner-proven; L1) and entry 1 trigger
   wording → split contract (Phase 1).
3. `README.md`: Red Team + Detection-as-Code expansion pointers with
   honest proof levels; no live claims for inert wiring.

## Acceptance

- validate diff is additive only (one new job).
- Catalogue/README proof vocabulary matches `expansion-STATE.md`.
- No new third-party action refs beyond pins already used in-repo.

Proof: static locally; python guards + actionlint prove in CI.
