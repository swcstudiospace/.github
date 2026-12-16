# Ship addendum — Poteto run 2 deltas (2026-12-14)

Extends `.planning/HANDOFF.md` (still authoritative for Steps
0–6). HITL reaffirmed: `.planning/HITL-REAFFIRMED.md`.
Ship vehicle unchanged: host-side `ultrathink-kickoff` →
`ultrathink-ship` (stateFile `01a274bd-…`). This sandbox has no
git/gh/task dispatch; nothing below claims a merge happened.

## Done inline this run (in working tree now)

- `docs/enterprise-quality-baseline.md` (new) — org code-quality /
  CI/CD pattern standard; every rule names its enforcer.
- `.github/workflows/validate.yml` — structural check now also
  covers `workflow-templates/red-team.yml` +
  `workflow-templates/detection-pipeline.yml` (Phase 06 verify set);
  L1 comment updated to U4 timing. Existing jobs otherwise identical.
- `.github/labeler.yml` — new `red-team` path label (label itself is
  a repo-settings creation, same posture as existing labels).
- Audit (grep over shipped bytes): no mutable `uses:` refs, no
  `write-all`, no `pull_request_target` workflow (one policy
  comment only), no event title/body interpolated into `run:`,
  `timeout-minutes:` across all 39 workflows, readable template
  `properties.json` files parse (0600 files ride host chmod).

## Host Step 1b — exact amendments (apply with editor/sed, verify diff)

1. `docs/three-bot-review.md`: insert before
   `## Swapping the OpenRouter model` the "Split trigger policy"
   section (merge-gate exhaustion-only via provider-select;
   advisory any-error sticky; original any-error decision recorded
   as superseded for the gate lane only) — full text in HANDOFF §1b(a).
2. `docs/catalogue.md` entry 1: replace
   `replace-on-failure, any-error trigger, sticky per run` with
   `ordered fallback, split trigger (gate exhaustion-only / advisory any-error), sticky per run`;
   append entry **36 Red Team CI/CD** (Security table, after 18):
   `| 36 | Red Team CI/CD | red-team.mjs + red-team.cases.json, .github/workflows/red-team.yml | PRs touching CI/CD + weekly + dispatch | D only | built (expansion) | static-proven + detector-proven in sandbox (8/8); L1 report-only until U4 flip evidence in the ship PR |`
3. `README.md`: add Red Team + Detection-as-Code +
   quality-baseline pointers with honest proof words (HANDOFF §1b(c)).
4. `.github/workflows/muse-review.yml` +
   `workflow-templates/muse-review.yml` driver-step comment:
   replace `any transport failure falls through, sticky per run`
   with `ordered fallback, sticky per run; gate lane advances on usage exhaustion only (docs/three-bot-activation.md)`.
   Identical edit in both files (template law).
5. `red-team.cases.json` laws: replace
   `L1 (week one): report mode — visible signal, never blocks a merge. L2 flip criteria live in docs/red-team.md.`
   with
   `L1: report mode — visible signal, never blocks a merge until the U4 flip evidence bars in docs/red-team.md are met in the ship PR.`
   Then re-run `node red-team.mjs --mode enforce` (cases re-validate).

## Host sequence (unchanged gates, tightened order)

0. HANDOFF Step 0 (delete probes, chmod 644 incl. files above,
   `gh pr list` O5 collision check) → Step 1 normalise `.planning/`
   + `mkdir .github/DISCUSSION_TEMPLATE` (bodies verbatim in
   `docs/github-suite-gaps.md`; sandbox write returns PATH_ESCAPE
   for new dirs — confirmed this run).
1. Step 1b amendments above; `node --check red-team.mjs`;
   `node red-team.mjs --mode enforce` (expect 8/8 CAUGHT, exit 0);
   `--check-yaml` 4-file set; python guards + tests; actionlint.
2. Branch `feat/code-actions-expansion-3bot-dac-redteam`, one
   commit per phase (`Refs SPE-…`), PR via `ultrathink-ship`.
   PR body: phases 1–6 summary, proof levels, U4 flip plan, O1/O2
   open gates, rollback = revert PR. Ride gate to genuine 5/5 +
   all-green (Fix loop via Code Actions; never weaken a gate).
3. U4 flip inside PR: first green report 8/8 → enforce dispatch
   green → flip commit (`validate.yml` job `Red Team` +
   `--mode enforce`; template default `enforce`) → re-ride to 5/5.
4. Required-check list for admin (O2): keep every currently-required
   context verbatim from `gh api …/branches/main/protection` +
   rules API output; **add** `Red Team`. Until applied, STATE says
   "enforcing job, not yet required".
5. Tracker sync (`link-existing`): close satisfied sub-issues via
   gateway per `.planning/graph-mapping.md` (48839 stays open
   until protection reads run; panel-only steps closed
   superseded-by-U5); `ultrathink-sync` writes PR links to
   Linear + Notion. Create no rows.
6. Post-merge trains (separately gated): ultrathink driver +
   `REVIEWER_REF` bumps (blocked until activation §0 budget/
   opt-outs/terms filled — O1), detections D1/D2, org rollout wave.
   Milestone audit/complete only after those states are recorded.
