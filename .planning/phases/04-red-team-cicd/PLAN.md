# Phase 04 — Red Team CI/CD pack (L1)

Context: zero Red Team coverage exists. Defences exist (SHA-pin
guard, workflow-hardening guard, fork guards, least-privilege
conventions) but nothing attacks them. HITL H3/H4: fixtures only,
L1 report-only week one → L2 blocking on criteria; five classes.

## Data shape (fixed before code)

`red-team.cases.json`: `{schema, cases:[{id, class, title, severity,
guard, detector, expect:"caught", rationale, fixture, references[]}]}`.
Fixture text is **data inside the JSON** — never a workflow file, so
GitHub can never execute an attack fixture. `--emit-fixtures <dir>`
materialises them for local study outside `.github/workflows/`.

Cases (8): pwn-request privileged-checkout; pwn-request secret-exfil;
injection via event text in `run:`; over-privileged `write-all`;
supply-chain mutable tag; supply-chain broad cache restore;
gate-abuse dependabot auto-merge; detection-evasion Sigma pair.

## Tasks

1. `red-team.cases.json` — schema + 8 cases, placeholders only
   (`EXAMPLE-PLACEHOLDER-NOT-A-SECRET`), no real targets.
2. `red-team.mjs` — zero-dep node runner: schema validation, one
   detector per case mirroring the named guard's semantics,
   `--mode report|enforce`, `--emit-fixtures`, `--check-yaml`
   structural linter (name/on/jobs, permissions, pin regex, no tabs).
3. `.github/workflows/red-team.yml` — this repo's L1 runner:
   path-triggered + weekly schedule + dispatch; fork guard; read-only
   permissions; SHA-pinned checkout; report uploaded as artifact;
   never a required check in L1.
4. `docs/red-team.md` — laws, case catalogue, how to add a case,
   L1→L2 flip criteria (7 clean days, all cases caught in CI,
   owner sign-off recorded in STATE).

## Acceptance

- `node red-team.mjs --mode enforce` exits 0: every attack caught.
- Runner refuses (exit 1) if any fixture path resolves under
  `.github/workflows/` or a case lacks required fields.
- Workflow passes `--check-yaml` and mirrors `validate.yml` hardening
  (fork guard, timeout, read-only top-level permissions).

Proof: runner-proven locally; L1 CI proof after merge.
